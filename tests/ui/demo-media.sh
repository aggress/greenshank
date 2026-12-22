#!/usr/bin/env bash
# The README's media from `gshank-server demo`, checking the demo's pages on the way:
# build gshank-server -> start the demo on a free port -> demo-shots.js -> stop it.
#
#   tests/ui/demo-media.sh [<out folder>]     (default docs/media)
#
# GSHANK_SERVER=<binary> uses that build instead of building one. The demo keeps its store in
# a temp folder under ~/.cache, removed when it stops; it reaches no machine.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="$(mkdir -p "${1:-$ROOT/docs/media}" && cd "${1:-$ROOT/docs/media}" && pwd)"
export PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}"

BIN="${GSHANK_SERVER:-}"
if [ -z "$BIN" ]; then
  echo "== build"
  (cd "$ROOT" && env -u INVOCATION_ID cargo build -q -p gshank-server --bin gshank-server)
  BIN="${CARGO_TARGET_DIR:-$ROOT/target}/debug/gshank-server"
fi

mkdir -p "$HOME/.cache"
DATA="$(mktemp -d "$HOME/.cache/gshank-demo-media-XXXXXX")"
PID=""
# Invoked only through the trap (SC2329 false positive for trap-called functions).
# shellcheck disable=SC2329
cleanup() {
  if [ -n "$PID" ]; then kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi
  rm -rf "$DATA"
}
trap cleanup EXIT

echo "== demo"
TMPDIR="$DATA" "$BIN" demo --port 0 > "$DATA/out" 2> "$DATA/err" &
PID=$!
for _ in $(seq 1 100); do grep -q '^Greenshank demo: http' "$DATA/out" 2>/dev/null && break; sleep 0.1; done
URL="$(sed -n 's|^Greenshank demo: \(http://127\.0\.0\.1:[0-9]*\)/$|\1|p' "$DATA/out")"
[ -n "$URL" ] || { echo "the demo didn't start:"; cat "$DATA/out" "$DATA/err"; exit 1; }
echo "   $URL"

echo "== media"
cd "$HERE"
[ -d node_modules ] || npm ci --no-audit --no-fund >/dev/null
node demo-shots.js "$URL" "$OUT"
