#!/usr/bin/env bash
# Both engines, each as its own command with its own exit status.
#
# This is the guard the connection layer lives under: the suite has to be green on SQLite and on a
# real PostgreSQL server, and this command fails if either pass fails. Run the passes one at a time
# with scripts/test_engine.sh when the whole thing does not fit in one terminal window.
set -uo pipefail
cd "$(dirname "$0")/.."

bash scripts/test_engine.sh sqlite "$@"
sqlite_status=$?
bash scripts/test_engine.sh postgres "$@"
pg_status=$?

echo
echo "sqlite exit $sqlite_status / postgres exit $pg_status"
if [ "$sqlite_status" -ne 0 ] || [ "$pg_status" -ne 0 ]; then
  exit 1
fi
