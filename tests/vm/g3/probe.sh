#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
status=$(systemctl is-system-running --wait) || test "$status" = degraded
if [[ -f /var/lib/g3-vm/live_lifecycle.py ]]; then
    exec python3 -I -B /var/lib/g3-vm/live_lifecycle.py observe
fi
if [[ -f /var/lib/g3-vm/native_window.py ]]; then
    exec python3 -I -B /var/lib/g3-vm/native_window.py observe
fi
if [[ -f /var/lib/g3-vm/window_driver.py ]]; then
    exec python3 -I -B /var/lib/g3-vm/window_driver.py observe
fi
exec python3 -I -B /var/lib/g3-vm/observe.py
