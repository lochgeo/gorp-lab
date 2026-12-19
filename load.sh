#!/usr/bin/env bash
# Run loadgen for one explicit algorithm. Override RATE, DURATION, CONCURRENCY
# through the environment; extra arguments after ALG are passed to loadgen.
#   ./load.sh PS256
#   RATE=500 DURATION=5s CONCURRENCY=50 ./load.sh ML-DSA-65 --pool-size 32
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <ALG> [extra loadgen args...]" >&2
  exit 2
fi

ALG="$1"
shift
RATE="${RATE:-1000}"
DURATION="${DURATION:-10s}"
CONCURRENCY="${CONCURRENCY:-100}"

exec go run ./loadgen \
  --alg "$ALG" \
  --rate "$RATE" \
  --duration "$DURATION" \
  --concurrency "$CONCURRENCY" \
  "$@"
