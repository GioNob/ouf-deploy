#!/usr/bin/env bash
set -euo pipefail
status=$(systemctl is-system-running --wait) || test "$status" = degraded
exec python3 -I -B /var/lib/g3-vm/observe.py
