#!/usr/bin/env bash
set -euo pipefail
: "${1:?HELD VM_SCENARIO_REQUIRED}"
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
test "$(hostname)" = vmtest
install -d -m 0700 /var/lib/g3-vm
case "$1" in
    nft-before-pointer-cas) exec bash migration-63l.sh pre ;;
esac
cp -R -- source /var/lib/g3-vm/
case "$1" in
    adapter-switch-quota)
        cp -R -- d107-fixture /var/lib/g3-vm/
        install -m 0600 quota_window_vm.py observe.py /var/lib/g3-vm/
        exec python3 -I -B /var/lib/g3-vm/quota_window_vm.py pre > pre.json ;;
    adapter-switch-*)
        if [[ "$1" == adapter-switch-semantic-t2 ]]; then
            cp -R -- semantic-t2-books semantic-t2-delivery /var/lib/g3-vm/
            chmod -R go-w /var/lib/g3-vm/semantic-t2-{books,delivery}
        fi
        if [[ "$1" == adapter-switch-semantic-t2 || "$1" == adapter-switch-semantic-release-forward ]]; then
            cp -R -- semantic-t2-executor /var/lib/g3-vm/
            chmod -R go-w /var/lib/g3-vm/semantic-t2-executor
        fi
        cp -R -- adapter-switch-controllers adapter-switch-inputs adapter-switch-sources adapter-switch-g2-sources /var/lib/g3-vm/
        chmod -R go-rwx /var/lib/g3-vm/adapter-switch-controllers
        install -m 0600 adapter_switch*.py mountpoints_runtime.py fixture_image.py observe.py signing.py live_observer.py plan_trace.py \
            adapter-switch-commit /var/lib/g3-vm/
        exec python3 -I -B /var/lib/g3-vm/adapter_switch.py pre "$1" > pre.json ;;
    window-live-lifecycle)
        cp -R -- delivery-checkout /var/lib/g3-vm/
        install -m 0600 live_lifecycle.py delivery_check.py delivery-pin observe.py window_start.py /var/lib/g3-vm/
        python3 -I -B /var/lib/g3-vm/live_lifecycle.py pre > pre.json
        sync
        exit
        ;;
    window-native-stage|window-native-signed|window-reboot-post-cas)
        cp -R -- delivery-checkout /var/lib/g3-vm/
        install -m 0600 native_window.py migration_63l.py delivery_check.py delivery-pin \
            observe.py scenario.py fixture_image.py live_observer.py plan_trace.py signing.py window_inputs.py issuer_cut.py window_start.py /var/lib/g3-vm/
        if [[ "$1" != window-native-stage ]]; then
            cp -R -- window-inputs window-g2-sources /var/lib/g3-vm/
        fi
        install -m 0700 runtime.sh /var/lib/g3-vm/
        python3 -I -B /var/lib/g3-vm/native_window.py pre "$1" > pre.json
        sync
        exit
        ;;
    window-*)
        install -m 0600 window_driver.py /var/lib/g3-vm/
        python3 -I -B /var/lib/g3-vm/window_driver.py pre "$1" > pre.json
        sync
        exit
        ;;
esac
install -m 0600 observe.py scenario.py fixture_image.py live_observer.py plan_trace.py signing.py c_probe_fixture.py compose_site.py /var/lib/g3-vm/
install -m 0700 runtime.sh /var/lib/g3-vm/
python3 -I -B /var/lib/g3-vm/scenario.py pre "$1" > pre.json
sync
