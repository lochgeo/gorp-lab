#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

EXE=""
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) EXE=".exe" ;;
esac

RUN_DIR="$ROOT/.run"
BIN_DIR="$ROOT/bin"
mkdir -p "$RUN_DIR" "$BIN_DIR"

STARTED=0
if ! curl -fsS --max-time 1 http://127.0.0.1:8080/health/live >/dev/null 2>&1; then
  STARTED=1
  bash "$ROOT/scripts/start-local.sh"
fi

cleanup() {
  rm -f "$RUN_DIR"/e2e-body.$$ "$RUN_DIR"/e2e-headers.$$ 2>/dev/null || true
  if [ "$STARTED" = "1" ]; then
    bash "$ROOT/scripts/stop-local.sh" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "==> Building token-gen"
(cd "$ROOT" && go build -o "$BIN_DIR/token-gen$EXE" ./token-gen)
TOKEN_GEN="$BIN_DIR/token-gen$EXE"

PASS=0
FAIL=0
BODY="$RUN_DIR/e2e-body.$$"
HDRS="$RUN_DIR/e2e-headers.$$"

pass() {
  echo "PASS  $1"
  PASS=$((PASS + 1))
}

fail() {
  echo "FAIL  $1"
  if [ -f "$BODY" ]; then
    echo "      body: $(tr '\n' ' ' <"$BODY" | cut -c1-300)"
  fi
  FAIL=$((FAIL + 1))
}

token_for() {
  (cd "$ROOT" && "$TOKEN_GEN" --keys-dir keys "$@")
}

http_status() {
  local method="$1" url="$2" token="${3:-}" extra="${4:-}"
  local args=(-sS --max-time 10 -o "$BODY" -w '%{http_code}' -X "$method")
  if [ -n "$token" ]; then
    args+=(-H "Authorization: Bearer $token")
  fi
  if [ -n "$extra" ]; then
    args+=(-H "$extra")
  fi
  curl "${args[@]}" "$url" || true
}

expect_status() {
  local desc="$1" want="$2" method="$3" url="$4" token="${5:-}" extra="${6:-}"
  local code
  code="$(http_status "$method" "$url" "$token" "$extra")"
  if [ "$code" = "$want" ]; then
    pass "$desc (status $code)"
  else
    fail "$desc: status $code, want $want"
  fi
}

expect_status_and_body() {
  local desc="$1" want="$2" needle="$3" method="$4" url="$5" token="${6:-}" extra="${7:-}"
  local code
  code="$(http_status "$method" "$url" "$token" "$extra")"
  if [ "$code" != "$want" ]; then
    fail "$desc: status $code, want $want"
    return
  fi
  if grep -q -- "$needle" "$BODY"; then
    pass "$desc (status $code, body contains $needle)"
  else
    fail "$desc: body does not contain $needle"
  fi
}

expect_status_and_absent() {
  local desc="$1" want="$2" forbidden="$3" method="$4" url="$5" token="${6:-}" extra="${7:-}"
  local code
  code="$(http_status "$method" "$url" "$token" "$extra")"
  if [ "$code" != "$want" ]; then
    fail "$desc: status $code, want $want"
    return
  fi
  if grep -q -- "$forbidden" "$BODY"; then
    fail "$desc: body unexpectedly contains $forbidden"
  else
    pass "$desc (status $code, body omits $forbidden)"
  fi
}

echo "==> Health and service endpoints"
expect_status_and_body "Gorp live" 200 '"status":"ok"' GET http://127.0.0.1:8080/health/live
expect_status_and_body "Gorp ready" 200 '"status":"ready"' GET http://127.0.0.1:8080/health/ready
expect_status "Gorp metrics" 200 GET http://127.0.0.1:9090/metrics
if grep -q 'gorp_build_info' "$BODY" && grep -q 'gorp_jwks_cached_keys' "$BODY" && grep -q 'gorp_jwks_age_seconds' "$BODY"; then
  pass "Gorp metrics expose build, JWKS gauge and JWKS age"
else
  fail "Gorp metrics missing build or JWKS metrics"
fi
expect_status_and_body "Gorp admin status" 200 '"jwks_ready":true' GET http://127.0.0.1:9091/admin/status
expect_status_and_body "Gorp admin status generation" 200 '"generation":1' GET http://127.0.0.1:9091/admin/status
expect_status_and_body "Gorp admin JWKS status" 200 '"key_count":9' GET http://127.0.0.1:9091/admin/jwks
expect_status "Gorp admin pprof disabled" 404 GET http://127.0.0.1:9091/debug/pprof/
expect_status "Admin live health" 200 GET http://127.0.0.1:9091/health/live
expect_status "Admin ready health" 200 GET http://127.0.0.1:9091/health/ready
expect_status_and_body "JWKS server health" 200 '"status":"ok"' GET http://127.0.0.1:9001/health
expect_status "JWKS document" 200 GET http://127.0.0.1:9001/.well-known/jwks.json
expect_status "JWKS alias" 200 GET http://127.0.0.1:9001/jwks.json
expect_status "JWKS inventory" 200 GET http://127.0.0.1:9001/keys
expect_status_and_body "Resource server health" 200 '"status":"ok"' GET http://127.0.0.1:9002/health
expect_status "Public /health through Gorp without token" 200 GET http://127.0.0.1:8080/health

echo "==> Valid tokens for all 8 algorithms"
for alg in PS256 PS384 RS256 ES256 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87 EdDSA; do
  token="$(token_for --alg "$alg")"
  expect_status_and_body "Valid $alg token via Gorp" 200 '"subject":"lochan"' GET http://127.0.0.1:8080/whoami "$token"
  if grep -q '"authenticated":true' "$BODY"; then
    pass "$alg /whoami reports gateway authenticated"
  else
    fail "$alg /whoami missing authenticated=true"
  fi
done

echo "==> Identity headers and spoof protection"
good_token="$(token_for --alg ML-DSA-65)"
code="$(http_status GET http://127.0.0.1:8080/whoami "$good_token" "X-Gorp-Subject: attacker")"
if [ "$code" = "200" ] && grep -q '"subject":"lochan"' "$BODY" && ! grep -q 'attacker' "$BODY"; then
  pass "Spoofed X-Gorp-Subject is overwritten by Gorp"
else
  fail "Spoof protection failed (status $code)"
fi
code="$(http_status GET http://127.0.0.1:8080/echo "$good_token" "X-Gorp-Authenticated: false")"
if [ "$code" = "200" ] && grep -q 'X-Gorp-Subject' "$BODY" && ! grep -qi 'attacker' "$BODY"; then
  pass "Echo endpoint sees injected identity headers"
else
  fail "Echo endpoint did not show identity headers (status $code)"
fi
code="$(curl -sS --max-time 10 -o "$BODY" -w '%{http_code}' \
  -H "Authorization: Bearer $good_token" \
  -H "X-Request-Id: req-e2e-123" \
  -H "X-Drop-Me: drop-me-secret" \
  http://127.0.0.1:8080/echo || true)"
if [ "$code" = "200" ] && grep -q 'X-Request-Id' "$BODY" && grep -q 'req-e2e-123' "$BODY" && ! grep -q 'X-Drop-Me' "$BODY" && ! grep -q 'drop-me-secret' "$BODY"; then
  pass "Header allowlist forwards X-Request-Id and drops X-Drop-Me"
else
  fail "Header allowlist check failed (status $code)"
fi
code="$(curl -sS --max-time 10 -o "$BODY" -w '%{http_code}' \
  -H "Authorization: Bearer $good_token" \
  -H "Content-Type: application/json" \
  -H "X-Only-This: route-ok" \
  http://127.0.0.1:8080/echo || true)"
if [ "$code" = "200" ] && grep -q 'X-Only-This' "$BODY" && grep -q 'route-ok' "$BODY" && ! grep -q 'Content-Type' "$BODY"; then
  pass "Route-level header allowlist overrides global allowlist"
else
  fail "Route-level header allowlist failed (status $code)"
fi
tenant_token="$(token_for --alg ES256 --tenant-id acme)"
expect_status_and_body "Extra claim mapped to X-Gorp-Tenant header" 200 '"X-Gorp-Tenant":\["acme"\]' GET http://127.0.0.1:8080/echo "$tenant_token"
code="$(curl -sS --max-time 10 -D "$HDRS" -o "$BODY" -w '%{http_code}' \
  -H "Authorization: Bearer $good_token" \
  -H "X-Request-Id: e2e-req-1" \
  http://127.0.0.1:8080/echo || true)"
if [ "$code" = "200" ] \
  && grep -qi '^X-Gorp-Proxy: gorp-lab' "$HDRS" \
  && grep -qi '^X-Content-Type-Options: nosniff' "$HDRS" \
  && grep -qi '^X-Request-Id: e2e-req-1' "$HDRS" \
  && grep -q 'e2e-req-1' "$BODY"; then
  pass "Response header hygiene and request ID propagation"
else
  fail "Response header hygiene/request ID failed (status $code)"
fi

echo "==> Authorization forwarding policy"
code="$(http_status GET http://127.0.0.1:8080/echo "$good_token")"
if [ "$code" = "200" ] && ! grep -q '"Authorization"' "$BODY"; then
  pass "Default route strips Authorization before upstream"
else
  fail "Default route leaked Authorization (status $code)"
fi
code="$(curl -sS --max-time 10 -o "$BODY" -w '%{http_code}' \
  -H "Authorization: Bearer $good_token" \
  -H "Proxy-Authorization: Basic should-strip" \
  -H "X-Request-Id: req-auth-1" \
  -H "X-Drop-Me: should-not-pass" \
  http://127.0.0.1:8080/echo-auth || true)"
if [ "$code" = "200" ] \
  && grep -q '"Authorization":\["Bearer ' "$BODY" \
  && ! grep -q '"Proxy-Authorization"' "$BODY" \
  && grep -q '"X-Request-Id":\["req-auth-1"\]' "$BODY" \
  && ! grep -q 'X-Drop-Me' "$BODY" \
  && grep -q '"X-Gorp-Subject"' "$BODY"; then
  pass "forward_authorization preserves Authorization while stripping/allowlist/identity rules still apply"
else
  fail "forward_authorization check failed (status $code)"
fi

echo "==> Negative authentication matrix"
expect_status_and_body "Missing token" 401 'missing_token' GET http://127.0.0.1:8080/whoami
code="$(curl -sS --max-time 10 -o "$BODY" -w '%{http_code}' -H 'Authorization: Basic abc' http://127.0.0.1:8080/whoami || true)"
if [ "$code" = "401" ] && grep -q 'invalid_token' "$BODY"; then
  pass "Malformed authorization scheme rejected (401)"
else
  fail "Malformed authorization scheme: status $code"
fi

neg_token="$(token_for --alg ML-DSA-65 --invalid-signature)"
expect_status_and_body "Invalid ML-DSA-65 signature" 401 'bad_signature' GET http://127.0.0.1:8080/whoami "$neg_token"
neg_token="$(token_for --alg PS256 --invalid-signature)"
expect_status_and_body "Invalid PS256 signature" 401 'bad_signature' GET http://127.0.0.1:8080/whoami "$neg_token"
neg_token="$(token_for --alg PS256 --expired)"
expect_status_and_body "Expired token" 401 'expired' GET http://127.0.0.1:8080/whoami "$neg_token"
neg_token="$(token_for --alg ES256 --not-yet-valid)"
expect_status_and_body "Not-yet-valid token" 401 'not_yet_valid' GET http://127.0.0.1:8080/whoami "$neg_token"
neg_token="$(token_for --alg ES256 --wrong-audience)"
expect_status_and_body "Wrong audience token" 401 'wrong_audience' GET http://127.0.0.1:8080/whoami "$neg_token"
neg_token="$(token_for --alg ML-DSA-65 --wrong-issuer)"
expect_status_and_body "Wrong issuer token" 401 'unknown_issuer' GET http://127.0.0.1:8080/whoami "$neg_token"

echo "==> Scope authorization"
if grep -q 'required_scopes: \[admin\]' "$ROOT/test-config/local.yaml"; then
  default_token="$(token_for --alg ES256)"
  expect_status_and_body "Missing required scope" 403 'insufficient_scope' GET http://127.0.0.1:8080/admin "$default_token"
  admin_token="$(token_for --alg ES256 --scope 'read write admin')"
  expect_status "Admin scope accepted and proxied" 404 GET http://127.0.0.1:8080/admin "$admin_token"
else
  echo "SKIP  scope route (/admin with required_scopes: [admin]) not configured"
fi

echo "==> Metrics after traffic"
expect_status "Gorp metrics after traffic" 200 GET http://127.0.0.1:9090/metrics
if grep -q 'gorp_http_requests_total' "$BODY" && grep -q 'gorp_auth_failures_total' "$BODY" && grep -q 'gorp_http_response_bytes_total' "$BODY" && grep -q 'gorp_upstream_request_duration_seconds' "$BODY"; then
  pass "Gorp metrics record requests, auth failures, response bytes, upstream latency"
else
  fail "Gorp metrics missing request/auth/response/upstream counters after traffic"
fi

echo
echo "E2E summary: $PASS passed, $FAIL failed"
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
