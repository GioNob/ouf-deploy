#!/bin/bash
# Fixture invoked by systemd before Docker. The state is written by pre.sh.
set -eu
cd /var/lib/g3-vm
read -r state writer_boot < state
boot=$(cat /proc/sys/kernel/random/boot_id)
case "$state" in
    quiescent) exit 0 ;;
    active)
        if [[ $(<mode) == c && $writer_boot != "$boot" &&
              $writer_boot =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]
        then
            echo "blocked $boot" > state.new
            mv state.new state
            exit 0
        fi ;;
esac
exit 1
