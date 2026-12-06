#!/usr/bin/env bash
set -euo pipefail
test "$(hostname)" = vmtest
case "${1:-}" in
    overlay2)
        daemon_config='{"features":{"containerd-snapshotter":false},"storage-driver":"overlay2"}'
        expected_driver=overlay2
        ;;
    containerd)
        daemon_config='{"features":{"containerd-snapshotter":true}}'
        expected_driver=overlayfs
        ;;
    *)
        printf '%s\n' '{"state":"HELD","reason":"G3_ENGINE_BACKEND_REQUIRED"}'
        exit 2
        ;;
esac
if [[ ! -f docker-29.8.1.tgz || ! -f containerd-static-2.3.5-linux-amd64.tar.gz ||
      ! -f containerd-static-2.3.5-linux-amd64.tar.gz.sha256sum ]]; then
    printf '%s\n' '{"state":"HELD","reason":"G3_ENGINE_INPUTS_REQUIRED"}'
    exit 2
fi
printf '%s  %s\n' d8db66739d2e28d4933786d73e918d9be643a67fbd835db1bf740d650a259e70 \
    docker-29.8.1.tgz | sha256sum --check --strict -
containerd_archive=containerd-static-2.3.5-linux-amd64.tar.gz
sha256sum --check --strict "$containerd_archive.sha256sum"
install -d -m 0755 /usr/local/bin /etc/docker
tar --extract --gzip --file docker-29.8.1.tgz --strip-components=1 --no-same-owner -C /usr/local/bin \
    docker/docker docker/dockerd docker/docker-init docker/docker-proxy docker/runc
tar --extract --gzip --file "$containerd_archive" --strip-components=1 --no-same-owner -C /usr/local/bin \
    bin/containerd bin/containerd-shim-runc-v2 bin/ctr
version=$(/usr/local/bin/containerd --version)
read -r _ _ containerd_version _ <<< "$version"
test "${containerd_version#v}" = 2.3.5
install -d -m 0700 /var/lib/g3-vm
install -m 0600 "$containerd_archive.sha256sum" /var/lib/g3-vm/
if [[ -f docker-initlayer ]]; then
    install -m 0755 docker-initlayer /usr/local/bin/docker-initlayer
fi
printf '%s\n' "$daemon_config" > /etc/docker/daemon.json
cat > /etc/systemd/system/containerd.service <<'EOF'
[Unit]
Description=Pinned system containerd for the disposable D-042 guest

[Service]
Type=notify
Environment=PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
UMask=0022
ExecStart=/usr/local/bin/containerd --address=/run/containerd/containerd.sock --state=/run/containerd
Delegate=yes
EOF
cat > /etc/systemd/system/docker.service <<'EOF'
[Unit]
Description=Pinned Engine for the disposable D-042 guest
Requires=containerd.service
After=network.target containerd.service

[Service]
# Fixture code restarts Docker before issuing requests on the new socket.
Type=notify
Environment=PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/usr/local/bin/dockerd --host=unix:///var/run/docker.sock --exec-root=/run/docker \
    --containerd=/run/containerd/containerd.sock --bridge=none --iptables=false --ip6tables=false
Delegate=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
if ! systemctl enable --now docker.service; then
    journalctl --boot --unit containerd.service --unit docker.service --no-pager
    exit 1
fi
for (( attempt = 0; attempt < 30; attempt++ )); do
    if driver=$(/usr/local/bin/docker --host unix:///var/run/docker.sock \
        info --format '{{.Driver}}' 2>/dev/null); then
        if [[ "$driver" != "$expected_driver" ]]; then
            printf '%s\n' '{"state":"HELD","reason":"G3_ENGINE_BACKEND_DRIFT"}'
            exit 2
        fi
        exit 0
    fi
    sleep 1
done
journalctl --boot --unit containerd.service --unit docker.service --no-pager
exit 1
