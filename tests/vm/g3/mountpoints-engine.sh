#!/usr/bin/env bash
set -euo pipefail
test "$(hostname)" = vmtest
printf '%s  %s\n' d8db66739d2e28d4933786d73e918d9be643a67fbd835db1bf740d650a259e70 \
    docker-29.8.1.tgz | sha256sum --check --strict -
install -d -m 0755 /usr/local/bin /etc/docker
tar --extract --gzip --file docker-29.8.1.tgz --strip-components=1 --no-same-owner -C /usr/local/bin
install -m 0755 docker-initlayer /usr/local/bin/docker-initlayer
cat > /etc/docker/daemon.json <<'EOF'
{"features":{"containerd-snapshotter":true}}
EOF
cat > /etc/systemd/system/docker.service <<'EOF'
[Unit]
Description=Pinned Engine for the disposable D-042 guest
After=network.target

[Service]
Environment=PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
UMask=0022
ExecStart=/usr/local/bin/dockerd --host=unix:///var/run/docker.sock --exec-root=/run/docker --bridge=none --iptables=false --ip6tables=false
Delegate=yes
EOF
systemctl daemon-reload
systemctl start docker.service
for (( attempt = 0; attempt < 30; attempt++ )); do
    if /usr/local/bin/docker --host unix:///var/run/docker.sock info >/dev/null 2>&1; then
        exit 0
    fi
    sleep 1
done
journalctl --boot --unit docker.service --no-pager
exit 1
