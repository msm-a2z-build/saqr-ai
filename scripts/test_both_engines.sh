#!/usr/bin/env bash
# Run the whole suite on both engines, in one command, and fail if either is not green.
#
# The Postgres side starts a real server (pgserver bundles the binaries, no system install), gives
# the run a database of its own, and then runs the same tests with SAQR_DB_URL pointed at it. The
# connection layer between the two dialects is only allowed to exist while this guard is loud: a
# call site that only ever runs on SQLite is exactly where the next silent break lives.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== sqlite =="
SAQR_DB_URL= python3 -m pytest "$@" 2>&1 | tail -6
sqlite_status=${PIPESTATUS[0]}

echo "== postgres =="
dsn=$(python3 - <<'PY'
import pgserver
print(pgserver.get_server("/tmp/pgdata-suite", cleanup_mode=None).get_uri())
PY
)
echo "server: $dsn"
SAQR_DB_URL="$dsn" python3 -m pytest "$@" 2>&1 | tail -6
pg_status=${PIPESTATUS[0]}

echo
echo "sqlite exit $sqlite_status / postgres exit $pg_status"
if [ "$sqlite_status" -ne 0 ] || [ "$pg_status" -ne 0 ]; then
  exit 1
fi
