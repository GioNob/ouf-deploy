#!/usr/bin/env bash
set -euo pipefail
install -d /var/lib/g3-vm /etc/systemd/system/docker.service.d
install -m 0755 guard.sh /var/lib/g3-vm/guard
boot=$(cat /proc/sys/kernel/random/boot_id)
echo "quiescent $boot" > /var/lib/g3-vm/state
echo "$1" > /var/lib/g3-vm/mode
cat > /etc/systemd/system/guard-fake.service <<'UNIT'
[Unit]
Description=G3 VM fixture guard
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/var/lib/g3-vm/guard
UNIT
cat > /etc/systemd/system/docker.service.d/guard.conf <<'UNIT'
[Unit]
Requires=guard-fake.service
After=guard-fake.service
UNIT
systemctl daemon-reload
systemctl enable docker.service
systemctl start guard-fake.service docker.service
case "$1" in
    a) ;;
    b|c) echo "active $boot" > /var/lib/g3-vm/state ;;
    *) exit 2 ;;
esac
nft add table inet g3_vm_probe
python3 -I -B observe.py pre "$1" > pre.json
sync
