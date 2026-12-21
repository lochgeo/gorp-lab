<p align="center">
  <img src="assets/banner.svg" alt="gorp-lab — local benchmark lab" width="100%">
</p>

<p align="center">
  <a href="https://github.com/lochgeo/gorp-lab/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/lochgeo/gorp-lab/ci.yml?style=for-the-badge&amp;label=CI" alt="CI"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.27.5-00ADD8?style=for-the-badge&amp;logo=go&amp;logoColor=white" alt="Go 1.27.5"></a>
  <img src="https://img.shields.io/badge/Algorithms-9_lab-0F766E?style=for-the-badge" alt="9 lab algorithms">
  <img src="https://img.shields.io/badge/Network-Loopback_only-0F766E?style=for-the-badge" alt="Loopback only">
</p>

# gorp-lab

Local development and benchmarking lab for [Gorp](https://github.com/lochgeo/gorp): nine signing algorithms, a public JWKS server, a token generator, a header-echo resource server, and a controlled-rate load generator. It is a separate repository from Gorp; Gorp does not contain the lab.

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
make e2e         # end-to-end token/header/policy test matrix (54 checks)
make benchmark   # 1,000 RPS default scenarios -> results/benchmark.csv
make lab-down    # stop services
```

How `make lab-up` finds Gorp:

- Default: builds Gorp from the sibling checkout at `../gorp` (override with `GORP_SRC=/path/to/gorp`).
- Or use a prebuilt binary: `GORP_BIN=/path/to/gorp make lab-up` (also `make build`).
- If neither is available, `lab-up` exits with instructions to clone Gorp or set `GORP_BIN`/`GORP_SRC`.
- To benchmark the Rust port instead, run `PROXY=rrp make lab-up`: builds the sibling `../rrp` checkout with `cargo build --release` (override with `RRP_SRC=/path/to/rrp` or `RRP_BIN=/path/to/rrp`). RRP accepts the same `test-config/local.yaml` and serves the same endpoints, so e2e and benchmark parameters are identical for head-to-head runs; example: `make lab-down && PROXY=rrp make lab-up && make e2e`.

Once running:

- Gorp proxy: `http://127.0.0.1:8080`
- Gorp metrics: `http://127.0.0.1:9090/metrics`
- Gorp admin: `http://127.0.0.1:9091/admin/status` and `/admin/jwks`
- JWKS server: `http://127.0.0.1:9001/.well-known/jwks.json`
- Resource echo server: `/whoami` and `/echo` via Gorp; `/ping` via Gorp with a token (direct `:9002/ping` returns `401` — see the endpoint table below)
- The resource server's own `/health` exists only as a startup-script wait target. It is **not** Gorp's health endpoint — see the endpoint table under [Benchmarking Gorp properly](#benchmarking-gorp-properly).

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

Gorp is started with `test-config/local.yaml`. That config expects Gorp on `:8080` (metrics on `:9090`, admin on `127.0.0.1:9091`), trusts issuer `http://localhost:9001` via `http://127.0.0.1:9001/.well-known/jwks.json` (explicit loopback avoids Windows `localhost` IPv6 ambiguity), allows all nine lab algorithms and audience `resource-api`, and proxies `/` to `http://127.0.0.1:9002` with auth enabled (`/health` is unauthenticated; `/admin` requires the `admin` scope; `/echo` demonstrates route-level issuer/audience/header policies; `/echo-auth` demonstrates `forward_authorization: true`). It also enables an inline header allowlist (`headers.allowlist` in `test-config/local.yaml`), extra claim mapping (`tenant_id` -> `X-Gorp-Tenant`), response header hygiene, request IDs, and admin endpoints. `token-gen` accepts `--tenant-id` to emit the example extra claim.

Logs are written to `.run/<service>.log`; `make lab-down` stops services using the local PID files.

## Benchmarking Gorp properly

The lab exists to measure **Gorp**, not the load generator: `loadgen` drives controlled-rate traffic at Gorp (`:8080`), Gorp verifies each token and proxies to the resource server (`:9002`), and the JWKS server (`:9001`) is only consulted in the background when keys refresh — never per request.

```text
loadgen ──► gorp :8080 ──► resource-server :9002     (hot path, measured)
                 ▲
                 └── background JWKS refresh ── jwks-server :9001
```

### Endpoint map (the `/health` confusion, settled)

Many endpoints share the name `/health`. They belong to different processes — only two of them say anything about Gorp:

| URL | Process | Meaning | Use it for |
|---|---|---|---|
| `http://127.0.0.1:8080/health/live` | Gorp proxy | Process is up | Liveness |
| `http://127.0.0.1:8080/health/ready` | Gorp proxy | JWKS loaded for every issuer **and** not draining | **Gate benchmarks on this** |
| `http://127.0.0.1:9090/health/live`, `/health/ready` | Gorp metrics listener | Same Gorp health handlers, metrics port | Liveness/readiness via `:9090` |
| `http://127.0.0.1:9002/ping` | Resource-server fixture | `401 {"error":"unauthorized"}` direct; `200 {"status":"ok","service":"resource-server"}` only with Gorp-resolved identity headers | Check `/ping` **through Gorp** (`http://127.0.0.1:8080/ping` with a valid token), never directly — direct access has no Gorp identity and is rejected |
| `http://127.0.0.1:9002/health` | Resource-server fixture | `{"status":"ok"}` — exists only so `lab-up` can wait for the fixture | Nothing in Gorp-land; do not copy this pattern as your app's health endpoint |
| `http://127.0.0.1:9001/health` | JWKS-server fixture | Same idea, for the JWKS fixture | Startup waiting only |

In particular, `resource-server` `/health` returning 200 tells you **nothing** about Gorp. Benchmarks must wait for Gorp `/health/ready` = 200 (the scripts already do). Every other resource-server endpoint (`/ping`, `/whoami`, `/echo`, `/headers`) returns `401` when called directly and only answers requests carrying the identity Gorp resolved — check them through `:8080` with a token.

### The workflow, step by step

```bash
# 0. Get latest of BOTH repos (the lab builds the sibling ../gorp checkout)
git -C ../gorp pull --ff-only
git pull --ff-only

# 1. Dependencies and keys (lab-up regenerates keys automatically if missing)
make setup
make keys

# 2. Start everything; wait until gorp reports ready
make lab-up
curl -fsS http://127.0.0.1:8080/health/ready    # {"status":"ready"} — do not bench before this
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9002/ping   # expect 401: direct ping has no Gorp identity; check it via :8080/ping with a token instead
make lab-status

# 3. Sanity first: a benchmark on a broken lab measures nothing
make e2e

# 4. Run the full suite (defaults: RATE=1000, DURATION=5s, CONCURRENCY=100)
make benchmark

# 5. Stop the lab when done
make lab-down
```

`make benchmark` runs twenty-five 5-second scenarios back to back and writes one CSV row each to `results/benchmark.csv` (`scenario,algorithm,rps,p50_ms,p95_ms,p99_ms,errors`):

| Scenario | What it isolates |
|---|---|
| `baseline-no-token` | Gorp + resource server with **no token verification** (`GET /health` through Gorp, no `Authorization`) — the floor every authenticated number sits on |
| `PS256`, `PS384`, `RS256`, `ES256`, `ES384`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `EdDSA` | One algorithm per run against `/whoami` (the realistic authenticated+proxied path) |
| `fat-<alg>` (per algorithm) | Same as above, but every pooled token carries a 1 KiB synthetic `app_data` claim (`--payload-pad-bytes 1024`) — the "fat JWT" scenario for payloads carrying application data |
| `mixed` | Equal-weight mix of all nine algorithms |
| `mixed-concurrency-100/500/1000` | Same mixed load with the loadgen concurrency cap raised |
| `mixed-max-conns-50/200` | Mixed load with loadgen `MaxConnsPerHost`/`MaxIdleConnsPerHost` capped |

Overrides (same variables work for `make load-*`):

```bash
make benchmark RATE=2000 DURATION=10s CONCURRENCY=200
make load-mldsa65 RATE=500 DURATION=10s CONCURRENCY=50   # single-scenario quick run
```

### Reading the results

- **`errors` must be 0.** Any non-zero error count (non-2xx, timeout, transport failure) invalidates the row — fix the lab/config first, don't average it away.
- **`rps` is achieved throughput** (`completed / elapsed`), not the target. If achieved < target, the generator waited on its concurrency semaphore: you are measuring the machine (often the generator itself), not offering the load you asked for.
- **Latency is nearest-rank p50/p95/p99 over completed attempts**, in milliseconds. Watch p99 for the saturation knee: flat p99 as rate/concurrency rises = headroom; p99 climbing = you found the ceiling.
- **Only compare rows with identical `RATE`/`DURATION`/`CONCURRENCY`** and the same machine state. Laptop noise is roughly ±10–15%; run the suite at least twice (three is better) and compare medians, commit hashes and lab/Gorp versions recorded alongside.

### Methodology — what these numbers are and are not

- **Tokens are pre-signed** into a pool (16 per algorithm) before the timed run and round-robined; signing cost is never in the loop. Per-request work measured is exactly Gorp's: parse, verify, claims/policy checks, header handling, proxying.
- **Plain HTTP on loopback, one machine.** Gorp, the resource server and the load generator share CPU, so results are *conservative* relative to a dedicated Gorp pod — and exclude TLS, ingress, CNI and real network costs. At the default 1,000 RPS the lab is far from saturation (latency stays in low milliseconds, also at concurrency 1000); raise `RATE` to find *your* knee, and expect load-generator timeouts when a single laptop saturates.
- **Derive capacity from CPU, not RPS alone:** measure Gorp process/container CPU delta over a run, divide by completed requests (`cpu_seconds_per_request`), then size with `required_vCPU = target_RPS × cpu_seconds_per_request / target_utilization` as in Gorp's [Performance and sizing](https://github.com/lochgeo/gorp/blob/main/docs/performance.md). Keep `results/benchmark.csv` out of git (it is ignored): copy it aside with the date, Gorp commit and parameters, e.g. `results/benchmark-2026-12-19-3a66348.csv`, before the next run overwrites it.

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

Generate a token and call the resource server **through Gorp** (direct `:9002` calls without Gorp's identity headers now get `401`):

```bash
TOKEN=$(go run ./token-gen --alg ML-DSA-65)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/echo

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
| `EdDSA` | `ed25519.pem` | `ed25519-001` | Ed25519 (OKP) |

- Private keys are unencrypted PKCS#8 PEM (`PRIVATE KEY`) written with 0600 files in a 0700 directory (best-effort `os.Chmod` on Windows).
- If all nine existing private keys parse and match their expected algorithm/key type, they are reused and not rewritten. `--force` regenerates all nine. Missing or invalid sets are regenerated.
- `keys/public/jwks.json` contains all nine public JWKs with `kid`, `alg`, `use: "sig"` and public fields only. RSA keys use `kty: "RSA"`, EC keys use `kty: "EC"` with `crv`, ML-DSA keys use the RFC 9964 AKP form (`kty: "AKP"`, `alg`, `pub`), and EdDSA keys use OKP (`kty: "OKP"`, `crv: "Ed25519"`, `x`). No private fields or private material are written to the public file.
- Key generation and the key summary never print private material.

## JWKS server (`go run ./jwks-server`)

Flags: `--addr` (default `127.0.0.1:9001`), `--keys-dir` (default `keys`). Logs startup only.

| Method & path | Response |
|---|---|
| `GET /.well-known/jwks.json` | Public JWKS JSON (`application/json`) |
| `GET /jwks.json` | Same public JWKS JSON |
| `GET /keys` | Inventory `{"keys":[{"kid","kty","alg","use","crv"?}, ...]}`; `crv` is present only for `EC` and `OKP` keys |
| `GET /health` | `{"status":"ok"}` |

On startup the server loads and validates `keys/public/jwks.json`. If that file is missing or invalid, it builds the public JWKS in memory from the nine private keys under `keys/private/`. It never serves private key material; the loader rejects JWKS documents containing private or unexpected JWK fields. Non-GET requests return `405` JSON with `Allow: GET`; unknown paths return `404` JSON.

## Token generator (`go run ./token-gen`)

Prints exactly one compact JWS line on stdout; all errors go to stderr with a non-zero exit code.

| Flag | Default | Meaning |
|---|---|---|
| `--alg` | `ML-DSA-65` | One of the nine supported algorithms; anything else (including `none`, `HS*`, `RS1`) is rejected |
| `--sub` | `lochan` | `sub` claim |
| `--aud` | `resource-api` | `aud` claim |
| `--issuer` | `http://localhost:9001` | `iss` claim |
| `--expires-in` | `15m` | Positive token lifetime; `exp = now + expires-in` |
| `--scope` | `read write` | Split on whitespace and commas into a JSON array claim |
| `--client-id` | `test-client` | `client_id` claim |
| `--keys-dir` | `keys` | Directory containing `private/` keys |
| `--payload-pad-bytes` | `0` | Add a synthetic `app_data` claim of exactly this many bytes to the payload (fat-JWT scenario; `1024` = 1 KiB of application data). Must be `>= 0` |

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

Flags: `--addr` (default `127.0.0.1:9002`). Test fixture only: it trusts and reports `X-Gorp-*` headers, never verifies tokens, and logs startup only. Only `GET` is accepted on its endpoints; other methods return `405` JSON with `Allow: GET`. Unknown paths return `404` JSON. Every endpoint except `/health` requires the Gorp-resolved identity (`X-Gorp-Authenticated: true` as injected by Gorp after token verification); direct access without it returns `401 {"error":"unauthorized"}` — check endpoints through the Gorp proxy with a valid token.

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

- `GET /ping` -> gated on the Gorp-resolved identity headers: with `X-Gorp-Authenticated: true` (as injected by Gorp after token verification) it returns `200 {"status":"ok","service":"resource-server"}`; without them — i.e. direct access bypassing Gorp — it returns `401 {"error":"unauthorized"}`. Check `/ping` through the Gorp proxy with a valid token (`GET http://127.0.0.1:8080/ping`), not directly.
- `GET /health` -> `200 {"status":"ok"}`. Startup-script wait target only — not Gorp's health endpoint (Gorp serves `/health/live` and `/health/ready` on `:8080`/`:9090`; see [Benchmarking Gorp properly](#benchmarking-gorp-properly)).
- `GET /whoami` -> gated on the Gorp-resolved identity headers like `/ping`:
  - Authenticated (`X-Gorp-Authenticated: true`, as injected by Gorp): HTTP `200`
    `{"status":"ok","identity":{"subject":"...","issuer":"...","client_id":"...","audience":["..."],"scope":["..."],"token_expiry":"..."},"gateway":{"authenticated":true}}`
  - Not authenticated (header absent or not `true`): HTTP `401 {"error":"unauthorized"}` — direct access bypassing Gorp is rejected.
- `GET /echo` -> request metadata (same identity gate; `401` without Gorp headers):
  `{"method":"GET","path":"/echo","query":"raw?query=string","headers":{"Header-Name":["value"]},"remote_addr":"127.0.0.1:54321","host":"127.0.0.1:9002"}`
  `query` is the raw query string (empty string when absent); `headers` is `map[string][]string`.
  `/echo-auth` is an alias of `/echo` used by the e2e suite to verify `forward_authorization: true`.
- `GET /headers` -> JSON object containing only the raw `X-Gorp-*` request headers present, keyed by canonical HTTP header name (for example `X-Gorp-Client-Id`). Repeated values are joined with `", "`. This is the raw header map, not the parsed identity; `{}` when only `X-Gorp-Authenticated` is present. Same identity gate (`401` direct).
- Every endpoint above except `/health` requires the Gorp-resolved identity headers. `/health` stays open only so the startup scripts can wait for the fixture before Gorp exists; it is not a pattern to copy (see the endpoint table under [Benchmarking Gorp properly](#benchmarking-gorp-properly)).

## Load generator (`go run ./loadgen`)

Controlled-rate benchmark. Tokens for the selected algorithms are signed once into a pool before the timed run; nothing is signed per request.

| Flag | Default | Meaning |
|---|---|---|
| `--alg` | `mixed` | `none` (no `Authorization` header baseline), `mixed`, or one of the nine algorithms |
| `--mix` | empty | Only valid with `--alg mixed`; e.g. `PS256=2,ML-DSA-65=1` (positive finite weights). Default is equal weights over all nine algorithms |
| `--rate` | `1000` | Target requests/second |
| `--duration` | `10s` | Dispatch window |
| `--concurrency` | `100` | Maximum in-flight requests |
| `--url` | `http://127.0.0.1:8080/whoami` | HTTP/HTTPS target URL |
| `--method` | `GET` | HTTP method |
| `--keys-dir` | `keys` | Private key directory (not read for `--alg none`) |
| `--pool-size` | `16` | Pre-generated tokens per selected algorithm |
| `--payload-pad-bytes` | `0` | Add a synthetic `app_data` claim of exactly this many bytes to every pooled token (fat-JWT scenario; `1024` = 1 KiB). Recorded as `payload_pad_bytes` in the JSON summary `config` |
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

# Equal-weight mixed load over all nine algorithms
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

The tests cover key generation/reuse, PKCS#8 round trips, public-only JWKS validation and inventory, all nine sign/verify paths (including ML-DSA and EdDSA), fat-payload (`app_data`) claim construction, negative claim modes, invalid-signature structure and verification failure, identity header parsing, mix validation and weighting, token-pool distribution and round-robin, scheduling helpers, percentiles and summary/CSV output, server handlers, and loadgen end-to-end runs against `httptest` servers.
