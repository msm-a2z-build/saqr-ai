#!/usr/bin/env bash
# Run the suite and let pytest's own exit status decide, not tail's.
#
# A green suite that cannot fail is worse than a red one: it stops you looking. Piping pytest into
# anything makes the pipeline report the last command's status, so this script sets pipefail and
# keeps the tail, which is only there to make the output readable.
set -euo pipefail
python3 -m pytest "$@" 2>&1 | tail -40
