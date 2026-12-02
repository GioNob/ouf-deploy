#!/usr/bin/env bash
set -euo pipefail
# Wait for the original boot transaction, including its failed dependency job.
status=$(systemctl is-system-running --wait) || test "$status" = degraded
python3 -I -B observe.py post "$1" > post.json
