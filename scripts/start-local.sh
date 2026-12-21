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

PROXY="${PROXY:-gorp}"
case "$PROXY" in
  gorp|rrp) ;;
  *)
    echo "ERROR: PROXY must be gorp or rrp (got: $PROXY)" >&2
    exit 1
    ;;
esac

for svc in gorp rrp; do
  if [ -f "$RUN_DIR/$svc.pid" ] && kill -0 "$(cat "$RUN_DIR/$svc.pid" 2>/dev/null)" 2>/dev/null; then
    echo "lab is already running ($svc). Use 'make lab-down' first."
    exit 0
  fi
done
rm -f "$RUN_DIR"/*.pid

cleanup_on_error() {
  local code=$?
  if [ "$code" -ne 0 ]; then
    echo "Startup failed; stopping any started services..." >&2
    bash "$ROOT/scripts/stop-local.sh" >/dev/null 2>&1 || true
  fi
  exit "$code"
}
trap cleanup_on_error EXIT

if [ ! -f "$ROOT/keys/public/jwks.json" ] || [ ! -f "$ROOT/keys/private/mldsa-65.pem" ] || [ ! -f "$ROOT/keys/private/ed25519.pem" ]; then
  echo "==> Generating lab keys"
  (cd "$ROOT" && go run ./keys)
fi

echo "==> Building jwks-server, resource-server"
(cd "$ROOT" && go build -o "$BIN_DIR/jwks-server$EXE" ./jwks-server)
(cd "$ROOT" && go build -o "$BIN_DIR/resource-server$EXE" ./resource-server)

if [ "$PROXY" = "rrp" ]; then
  PROXY_LABEL="RRP"
  if [ -n "${RRP_BIN:-}" ]; then
    RRP_BIN_PATH="$RRP_BIN"
    if [ ! -x "$RRP_BIN_PATH" ] && [ ! -f "$RRP_BIN_PATH" ]; then
      echo "ERROR: RRP_BIN points to a missing file: $RRP_BIN_PATH" >&2
      exit 1
    fi
    echo "==> Using RRP binary from RRP_BIN=$RRP_BIN_PATH"
  else
    RRP_SRC="${RRP_SRC:-$ROOT/../rrp}"
    if [ ! -f "$RRP_SRC/Cargo.toml" ]; then
      echo "ERROR: RRP source not found at: $RRP_SRC" >&2
      echo "Clone RRP next to this repo: git clone https://github.com/lochgeo/rrp.git \"$ROOT/../rrp\"" >&2
      echo "or set RRP_SRC=/path/to/rrp source checkout, or RRP_BIN=/path/to/rrp binary." >&2
      exit 1
    fi
    echo "==> Building RRP (release) from $RRP_SRC"
    (cd "$RRP_SRC" && cargo build --release)
    RRP_BIN_PATH="$RRP_SRC/target/release/rrp$EXE"
  fi
  PROXY_BIN_PATH="$RRP_BIN_PATH"
else
  PROXY_LABEL="Gorp"
  if [ -n "${GORP_BIN:-}" ]; then
    GORP_BIN_PATH="$GORP_BIN"
    if [ ! -x "$GORP_BIN_PATH" ] && [ ! -f "$GORP_BIN_PATH" ]; then
      echo "ERROR: GORP_BIN points to a missing file: $GORP_BIN_PATH" >&2
      exit 1
    fi
    echo "==> Using Gorp binary from GORP_BIN=$GORP_BIN_PATH"
  else
    GORP_SRC="${GORP_SRC:-$ROOT/../gorp}"
    if [ ! -f "$GORP_SRC/go.mod" ] || [ ! -d "$GORP_SRC/cmd/gorp" ]; then
      echo "ERROR: Gorp source not found at: $GORP_SRC" >&2
      echo "Clone Gorp next to this repo: git clone https://github.com/lochgeo/gorp.git \"$ROOT/../gorp\"" >&2
      echo "or set GORP_SRC=/path/to/gorp source checkout, or GORP_BIN=/path/to/gorp binary." >&2
      exit 1
    fi
    echo "==> Building Gorp from $GORP_SRC"
    (cd "$GORP_SRC" && CGO_ENABLED=0 go build -o "$BIN_DIR/gorp$EXE" ./cmd/gorp)
    GORP_BIN_PATH="$BIN_DIR/gorp$EXE"
  fi
  PROXY_BIN_PATH="$GORP_BIN_PATH"
fi

start_service() {
  local name="$1"
  local dir="$2"
  shift 2
  echo "==> Starting $name"
  (cd "$dir" && exec "$@") >"$RUN_DIR/$name.log" 2>&1 &
  local pid=$!
  echo "$pid" >"$RUN_DIR/$name.pid"
}

wait_for_url() {
  local name="$1"
  local url="$2"
  local tries="${3:-80}"
  local i
  for ((i = 1; i <= tries; i++)); do
    if curl -fsS --max-time 1 "$url" >/dev/null 2>&1; then
      echo "    $name ready at $url"
      return 0
    fi
    if [ -f "$RUN_DIR/$name.pid" ] && ! kill -0 "$(cat "$RUN_DIR/$name.pid")" 2>/dev/null; then
      echo "ERROR: $name exited before becoming ready" >&2
      tail -n 20 "$RUN_DIR/$name.log" >&2 || true
      return 1
    fi
    sleep 0.25
  done
  echo "ERROR: $name did not become ready at $url" >&2
  tail -n 20 "$RUN_DIR/$name.log" >&2 || true
  return 1
}

start_service jwks-server "$ROOT" \
  "$BIN_DIR/jwks-server$EXE" --addr 127.0.0.1:9001 --keys-dir keys
wait_for_url jwks-server "http://127.0.0.1:9001/health"

start_service resource-server "$ROOT" \
  "$BIN_DIR/resource-server$EXE" --addr 127.0.0.1:9002
wait_for_url resource-server "http://127.0.0.1:9002/health"

start_service "$PROXY" "$ROOT" \
  "$PROXY_BIN_PATH" --config test-config/local.yaml
wait_for_url "$PROXY" "http://127.0.0.1:8080/health/ready"

trap - EXIT

cat <<EOF

$PROXY_LABEL lab is running.

  $PROXY_LABEL proxy:       http://127.0.0.1:8080
  $PROXY_LABEL live:        http://127.0.0.1:8080/health/live
  $PROXY_LABEL ready:       http://127.0.0.1:8080/health/ready
  $PROXY_LABEL metrics:     http://127.0.0.1:9090/metrics
  $PROXY_LABEL admin:       http://127.0.0.1:9091/admin/status
  JWKS server:      http://127.0.0.1:9001/.well-known/jwks.json
  Resource server:  http://127.0.0.1:9002/health

Generate a token:
  go run ./token-gen --alg ML-DSA-65

Logs:  $RUN_DIR/<service>.log
Stop:  make lab-down
EOF
