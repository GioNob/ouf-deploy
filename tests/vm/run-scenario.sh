#!/usr/bin/env bash
set -euo pipefail
test "$#" -eq 1 || { echo "usage: bash run-scenario.sh suite/case" >&2; exit 2; }
exec python3 -I -B "$(dirname "$0")/harness.py" "$1"
