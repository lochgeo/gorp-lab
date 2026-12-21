#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="$ROOT/bin"
mkdir -p "$BIN_DIR"

EXE=""
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) EXE=".exe" ;;
esac

echo "==> Building gorp-lab tools"
(cd "$ROOT" && go build -o "$BIN_DIR/jwks-server$EXE" ./jwks-server)
(cd "$ROOT" && go build -o "$BIN_DIR/resource-server$EXE" ./resource-server)
(cd "$ROOT" && go build -o "$BIN_DIR/token-gen$EXE" ./token-gen)
(cd "$ROOT" && go build -o "$BIN_DIR/loadgen$EXE" ./loadgen)

if [ -n "${GORP_BIN:-}" ]; then
  echo "==> Using Gorp binary from GORP_BIN=$GORP_BIN (not copied)"
else
  GORP_SRC="${GORP_SRC:-$ROOT/../gorp}"
  if [ -f "$GORP_SRC/go.mod" ] && [ -d "$GORP_SRC/cmd/gorp" ]; then
    echo "==> Building Gorp from $GORP_SRC"
    (cd "$GORP_SRC" && CGO_ENABLED=0 go build -trimpath -o "$BIN_DIR/gorp$EXE" ./cmd/gorp)
  else
    echo "==> Skipping Gorp build (source not found at $GORP_SRC; set GORP_SRC or GORP_BIN)"
  fi
fi

if [ -n "${RRP_BIN:-}" ]; then
  echo "==> Using RRP binary from RRP_BIN=$RRP_BIN (not copied)"
else
  RRP_SRC="${RRP_SRC:-$ROOT/../rrp}"
  if [ -f "$RRP_SRC/Cargo.toml" ]; then
    echo "==> Building RRP (release) from $RRP_SRC"
    (cd "$RRP_SRC" && cargo build --release)
    cp "$RRP_SRC/target/release/rrp$EXE" "$BIN_DIR/rrp$EXE"
  else
    echo "==> Skipping RRP build (source not found at $RRP_SRC; set RRP_SRC or RRP_BIN)"
  fi
fi

echo "Built lab binaries in $BIN_DIR"
