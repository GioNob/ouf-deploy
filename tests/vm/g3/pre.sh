#!/usr/bin/env bash
set -euo pipefail
case "$1" in
    nft-before-pointer-cas) exec bash migration-63l.sh pre ;;
esac
test "$(hostname)" = vmtest
install -d -m 0700 /var/lib/g3-vm
cp -R -- source /var/lib/g3-vm/
install -m 0600 observe.py scenario.py live_observer.py plan_trace.py /var/lib/g3-vm/
install -m 0600 observe.py scenario.py c_probe_fixture.py /var/lib/g3-vm/
install -m 0600 observe.py scenario.py compose_site.py /var/lib/g3-vm/
install -m 0700 runtime.sh /var/lib/g3-vm/
python3 -I -B /var/lib/g3-vm/scenario.py pre "$1" > pre.json
sync
