#!/usr/bin/env bash
set -euo pipefail
test "$(hostname)" = vmtest
case "$1" in
    pre)
        install -d -m 0700 /var/lib/g3-vm
        cp -R -- source /var/lib/g3-vm/
        cp -R -- delivery-checkout /var/lib/g3-vm/
        install -m 0600 observe.py scenario.py fixture_image.py migration_63l.py delivery_check.py signing.py delivery-pin /var/lib/g3-vm/
        install -m 0700 runtime.sh /var/lib/g3-vm/
        python3 -I -B /var/lib/g3-vm/migration_63l.py pre > pre.json
        ;;
    post)
        status=$(systemctl is-system-running --wait) || test "$status" = degraded
        python3 -I -B /var/lib/g3-vm/migration_63l.py post > post.json
        ;;
    *) exit 2 ;;
esac
