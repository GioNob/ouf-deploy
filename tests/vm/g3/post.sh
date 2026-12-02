#!/usr/bin/env bash
set -euo pipefail
case "$1" in
    nft-before-pointer-cas) exec bash migration-63l.sh post ;;
esac
status=$(systemctl is-system-running --wait) || test "$status" = degraded
python3 -I -B /var/lib/g3-vm/scenario.py post "$1" > post.json
