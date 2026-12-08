#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
case "$1" in
    nft-before-pointer-cas) exec bash migration-63l.sh post ;;
esac
status=$(systemctl is-system-running --wait) || test "$status" = degraded
case "$1" in
    adapter-switch-quota)
        exec python3 -I -B /var/lib/g3-vm/quota_window_vm.py post > post.json ;;
    adapter-switch-*) exec python3 -I -B /var/lib/g3-vm/adapter_switch.py post "$1" > post.json ;;
    window-live-lifecycle)
        exec python3 -I -B /var/lib/g3-vm/live_lifecycle.py post > post.json ;;
    window-native-stage|window-native-signed|window-reboot-post-cas)
        exec python3 -I -B /var/lib/g3-vm/native_window.py post "$1" > post.json ;;
    window-*) exec python3 -I -B /var/lib/g3-vm/window_driver.py post "$1" > post.json ;;
esac
python3 -I -B /var/lib/g3-vm/scenario.py post "$1" > post.json
