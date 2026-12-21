#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_DIR="$ROOT/.run"

check_one() {
  local name="$1"
  local url="$2"
  local pidfile="$RUN_DIR/$name.pid"
  if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile" 2>/dev/null)" 2>/dev/null; then
    if curl -fsS --max-time 1 "$url" >/dev/null 2>&1; then
      echo "$name: running (pid $(cat "$pidfile"), healthy)"
    else
      echo "$name: running (pid $(cat "$pidfile"), NOT healthy at $url)"
    fi
  else
    echo "$name: stopped"
  fi
}

check_one jwks-server "http://127.0.0.1:9001/health"
check_one resource-server "http://127.0.0.1:9002/health"
check_one gorp "http://127.0.0.1:8080/health/ready"
check_one rrp "http://127.0.0.1:8080/health/ready"
