#!/usr/bin/env bash
# The approval page's browser tests in one engine:
# build ui_world -> make a certificate for greenshank.example.com -> start the worlds
# and a TLS front end for each -> run ui.test.js in $BROWSER (chromium, the default,
# firefox or webkit; browsers.sh runs all three). UI_SUITE=shots.js takes screenshots instead.
# GSHANK_UI_KIT=<folder> serves a theme kit (laid out as theme_dir) in place of the plain look.
#
# Everything lives in a temp folder under ~/.cache, removed on exit. The worlds and front
# ends read a pipe this script holds open, and exit when it closes, so nothing outlives the
# run even if this script is killed.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
NAME=greenshank.example.com
BROWSER="${BROWSER:-chromium}"
export BROWSER PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}"
EX="${CARGO_TARGET_DIR:-$ROOT/target}/debug/examples/ui_world"

mkdir -p "$HOME/.cache"
DATA="$(mktemp -d "$HOME/.cache/gshank-ui-XXXXXX")"
# Invoked only through the trap (SC2329 false positive for trap-called functions).
# shellcheck disable=SC2329
cleanup() {
  exec 3>&- || true
  sleep 0.5
  [ -n "${KEEP_DATA:-}" ] && echo "KEEP_DATA set; kept $DATA" || rm -rf "$DATA"
}
trap cleanup EXIT

echo "== build"
(cd "$ROOT" && env -u INVOCATION_ID cargo build -q -p gshank-server --example ui_world)

echo "== certificate"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj "/CN=$NAME" \
  -addext "subjectAltName=DNS:$NAME" -keyout "$DATA/key.pem" -out "$DATA/cert.pem" 2>/dev/null
SPKI="$(openssl x509 -in "$DATA/cert.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)"

# Each world: its name and ui_world's arguments. The passkey flows (Chromium only) each
# need a world of their own, with no passkey yet.
# The look world also has a root step waiting; the root step flows have their own.
WORLDS=("look:routine key rootstep" "lookroot:root key")
# Screenshot suites also look at a root step waiting for its deployment and one that has run.
[ "${UI_SUITE:-ui.test.js}" != ui.test.js ] && WORLDS+=("lookwait:routine key rootstep rootwait" "lookdone:routine key rootstep rootdone" "lookonhost:routine key rootstep rootonhost")
[ "$BROWSER" = chromium ] && WORLDS+=("approve:routine" "reject:routine" "cancel:root" "rootapprove:routine rootflow" "rootreject:routine rootflow")

echo "== worlds"
mkfifo "$DATA/hold"
for w in "${WORLDS[@]}"; do
  # shellcheck disable=SC2086 # the arguments split on purpose
  "$EX" ${w#*:} < "$DATA/hold" > "$DATA/${w%%:*}.json" 2> "$DATA/${w%%:*}.err" &
done
exec 3> "$DATA/hold"
ready() { # wait for a non-empty file, at most 60 s
  for _ in $(seq 1 300); do [ -s "$1" ] && return 0; sleep 0.2; done
  echo "not ready: $1"; cat "${1%.json}.err" 2>/dev/null; exit 1
}
for w in "${WORLDS[@]}"; do
  n="${w%%:*}"
  ready "$DATA/$n.json"
  web="$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1])).web)' "$DATA/$n.json")"
  # 3>&-: a front end that inherited the pipe's write end would hold it open itself, and it and
  # its world would outlive the run (with the memlease lease).
  node "$HERE/front.js" "$web" "$DATA/cert.pem" "$DATA/key.pem" < "$DATA/hold" > "$DATA/$n.front" 2> "$DATA/$n.front.err" 3>&- &
done
for w in "${WORLDS[@]}"; do ready "$DATA/${w%%:*}.front"; done

# One file for the suite: the SPKI hash and each world's ports, ids, code and record file.
node -e '
  const fs = require("fs"); const [dir, spki, ...names] = process.argv.slice(1); const worlds = {};
  for (const n of names) worlds[n] = { ...JSON.parse(fs.readFileSync(`${dir}/${n}.json`)), ...JSON.parse(fs.readFileSync(`${dir}/${n}.front`)) };
  fs.writeFileSync(`${dir}/config.json`, JSON.stringify({ spki, worlds }));
' "$DATA" "$SPKI" "${WORLDS[@]%%:*}"

echo "== playwright ($BROWSER)"
cd "$HERE"
[ -d node_modules ] || npm ci --no-audit --no-fund >/dev/null
set +e
node "${UI_SUITE:-ui.test.js}" "$DATA/config.json"
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
  for w in "${WORLDS[@]}"; do n="${w%%:*}"; [ -s "$DATA/$n.err" ] && { echo "=== $n stderr"; tail -20 "$DATA/$n.err"; }; done
fi
echo "ui suite exit: $rc"
exit $rc
