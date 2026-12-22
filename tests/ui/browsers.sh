#!/usr/bin/env bash
# The approval page's browser tests in every engine: run.sh once
# per engine in $BROWSERS (default chromium firefox webkit). WebKit needs the system
# libraries Playwright's WebKit needs. Exits non-zero if any run fails.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rc=0
for b in ${BROWSERS:-chromium firefox webkit}; do
  echo "== $b"
  BROWSER="$b" bash "$HERE/run.sh" || { echo "FAILED: $b"; rc=1; }
done
exit $rc
