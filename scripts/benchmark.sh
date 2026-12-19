#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

EXE=""
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) EXE=".exe" ;;
esac

RATE="${RATE:-1000}"
DURATION="${DURATION:-5s}"
CONCURRENCY="${CONCURRENCY:-100}"
CONCURRENCY_LEVELS="${CONCURRENCY_LEVELS:-100 500 1000}"
OUT="${OUT:-results/benchmark.csv}"
BIN_DIR="$ROOT/bin"
mkdir -p "$BIN_DIR" "$ROOT/results"

if ! curl -fsS --max-time 2 http://127.0.0.1:8080/health/ready >/dev/null 2>&1; then
  echo "Gorp is not running; run 'make lab-up' first." >&2
  exit 1
fi

echo "==> Building loadgen"
(cd "$ROOT" && go build -o "$BIN_DIR/loadgen$EXE" ./loadgen)
LOADGEN="$BIN_DIR/loadgen$EXE"

TMP_CSV="$ROOT/results/.loadgen-row.$$.csv"
cleanup() {
  rm -f "$TMP_CSV"
}
trap cleanup EXIT

echo "scenario,algorithm,rps,p50_ms,p95_ms,p99_ms,errors" >"$OUT"

run_case() {
  local scenario="$1"
  shift
  rm -f "$TMP_CSV"
  echo "==> $scenario: rate=$RATE duration=$DURATION args=$*"
  (cd "$ROOT" && "$LOADGEN" --keys-dir keys --csv-out "$TMP_CSV" "$@" >/dev/null)
  local row
  row="$(tail -n 1 "$TMP_CSV")"
  echo "$scenario,$row" >>"$OUT"
  echo "    $scenario,$row"
}

URL_WHOAMI="${URL:-http://127.0.0.1:8080/whoami}"
URL_HEALTH="http://127.0.0.1:8080/health"

run_case "baseline-no-token" --alg none --url "$URL_HEALTH" --rate "$RATE" --duration "$DURATION" --concurrency "$CONCURRENCY"

for alg in PS256 PS384 RS256 ES256 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87 EdDSA; do
  run_case "$alg" --alg "$alg" --url "$URL_WHOAMI" --rate "$RATE" --duration "$DURATION" --concurrency "$CONCURRENCY"
done

# Fat-JWT scenario: every pooled token carries a 1 KiB synthetic app_data
# claim, measuring parse/verify/copy cost for application-sized payloads.
for alg in PS256 PS384 RS256 ES256 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87 EdDSA; do
  run_case "fat-$alg" --alg "$alg" --payload-pad-bytes 1024 --url "$URL_WHOAMI" --rate "$RATE" --duration "$DURATION" --concurrency "$CONCURRENCY"
done

run_case "mixed" --alg mixed --url "$URL_WHOAMI" --rate "$RATE" --duration "$DURATION" --concurrency "$CONCURRENCY"

for c in $CONCURRENCY_LEVELS; do
  run_case "mixed-concurrency-$c" --alg mixed --url "$URL_WHOAMI" --rate "$RATE" --duration "$DURATION" --concurrency "$c"
done

run_case "mixed-max-conns-50" --alg mixed --url "$URL_WHOAMI" --rate "$RATE" --duration "$DURATION" --concurrency "$CONCURRENCY" --max-conns-per-host 50 --max-idle-conns-per-host 50
run_case "mixed-max-conns-200" --alg mixed --url "$URL_WHOAMI" --rate "$RATE" --duration "$DURATION" --concurrency "$CONCURRENCY" --max-conns-per-host 200 --max-idle-conns-per-host 200

echo
echo "Benchmark report written to $OUT"
