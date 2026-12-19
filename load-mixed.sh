#!/usr/bin/env bash
# Run the default equal-weight mixed load across all 8 algorithms. Override
# RATE, DURATION, CONCURRENCY through the environment; extra arguments are
# passed to loadgen (for example --mix PS256=2,ML-DSA-65=1).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

RATE="${RATE:-1000}"
DURATION="${DURATION:-10s}"
CONCURRENCY="${CONCURRENCY:-100}"

exec go run ./loadgen \
  --alg mixed \
  --rate "$RATE" \
  --duration "$DURATION" \
  --concurrency "$CONCURRENCY" \
  "$@"
