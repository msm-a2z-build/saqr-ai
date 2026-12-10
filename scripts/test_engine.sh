#!/usr/bin/env bash
# Run the whole suite on one engine and let pytest's exit status be the answer.
#
#   scripts/test_engine.sh sqlite   [pytest args...]
#   scripts/test_engine.sh postgres [pytest args...]
#
# Each engine gets its own command and its own exit status, so neither pass can hide the other's
# failure. scripts/test_both_engines.sh calls this twice and fails if either fails; the point of
# the second pass is that the connection layer between the two dialects breaks quietly, and a call
# site that only ever runs on SQLite is where the next silent break lives.
set -euo pipefail
cd "$(dirname "$0")/.."

engine="${1:?usage: test_engine.sh sqlite|postgres [pytest args...]}"
shift || true

case "$engine" in
  sqlite)
    export SAQR_DB_URL=""
    echo "== sqlite =="
    ;;
  postgres)
    dsn=$(python3 - <<'PY'
import pgserver
print(pgserver.get_server("/tmp/pgdata-suite", cleanup_mode=None).get_uri())
PY
)
    export SAQR_DB_URL="$dsn"
    echo "== postgres: $dsn =="
    ;;
  *)
    echo "unknown engine: $engine (expected sqlite or postgres)" >&2
    exit 2
    ;;
esac

python3 -m pytest "$@" 2>&1 | tail -40
