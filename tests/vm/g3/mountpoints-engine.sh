#!/usr/bin/env bash
set -euo pipefail
test "$(hostname)" = vmtest
mode=${1-}
case "$mode" in
    verify|reboot) ;;
    *) printf '%s\n' 'HELD VM_ENGINE_MODE_REQUIRED' >&2; exit 2 ;;
esac
if [[ $mode == verify ]]; then
    engine=
    for (( attempt = 0; attempt < 30; attempt++ )); do
        if engine=$(/usr/local/bin/docker --host unix:///var/run/docker.sock version \
                --format '{{.Server.Version}} {{.Server.GitCommit}}' 2>/dev/null); then
            break
        fi
        sleep 1
    done
    read -r docker_version docker_commit <<< "$engine"
    dockerd_pid=$(systemctl show docker.service --property=MainPID --value)
    containerd_pid=$(systemctl show containerd.service --property=MainPID --value)
    test "$(readlink "/proc/$dockerd_pid/exe")" = /usr/local/bin/dockerd
    test "$(readlink "/proc/$containerd_pid/exe")" = /usr/local/bin/containerd
    tr '\0' '\n' < "/proc/$dockerd_pid/cmdline" |
        grep -Fx -- '--containerd=/run/containerd/containerd.sock' >/dev/null
    runtime=$(/usr/local/bin/ctr --address /run/containerd/containerd.sock version)
    containerd_version=$(awk '/^Server:/{server=1} server && $1=="Version:"{print $2; exit}' <<< "$runtime")
    test "$docker_version" = 29.8.1
    test "${docker_commit:0:7}" = 464cd50
    test "${containerd_version#v}" = 2.3.5
    printf '%s %s %.7s %s\n' "$(cat /proc/sys/kernel/random/boot_id)" \
        "$docker_version" "$docker_commit" "${containerd_version#v}"
    exit
fi
containerd_archive=containerd-static-2.3.5-linux-amd64.tar.gz
if [[ ! -f docker-29.8.1.tgz || ! -f $containerd_archive || ! -f $containerd_archive.sha256sum ]]; then
    printf '%s\n' 'HELD VM_ENGINE_ARCHIVES_REQUIRED' >&2
    exit 2
fi
printf '%s  %s\n' d8db66739d2e28d4933786d73e918d9be643a67fbd835db1bf740d650a259e70 \
    docker-29.8.1.tgz | sha256sum --check --strict -
sha256sum --check --strict "$containerd_archive.sha256sum"
install -d -m 0755 /usr/local/bin /etc/docker
install -d -m 0700 /var/lib/g3-vm
tar --extract --gzip --file docker-29.8.1.tgz --strip-components=1 --no-same-owner -C /usr/local/bin \
    docker/docker docker/dockerd docker/docker-init docker/docker-proxy docker/runc
# The fixed R3 readers use /usr/bin/docker on the same socket as the pinned CLI.
ln -sT /usr/local/bin/docker /usr/bin/docker
tar --extract --gzip --file "$containerd_archive" --strip-components=1 --no-same-owner -C /usr/local/bin \
    bin/containerd bin/containerd-shim-runc-v2 bin/ctr
version=$(/usr/local/bin/containerd --version)
read -r _ _ containerd_version _ <<< "$version"
test "${containerd_version#v}" = 2.3.5
install -m 0600 "$containerd_archive.sha256sum" /var/lib/g3-vm/
if [[ -f docker-initlayer ]]; then
    install -m 0755 docker-initlayer /usr/local/bin/docker-initlayer
fi
cat > /etc/docker/daemon.json <<'EOF'
{"features":{"containerd-snapshotter":true}}
EOF
cat > /etc/systemd/system/containerd.service <<'EOF'
[Unit]
Description=Pinned system containerd for the disposable G3 guest

[Service]
Type=notify
Environment=PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
UMask=0022
ExecStart=/usr/local/bin/containerd --address=/run/containerd/containerd.sock --state=/run/containerd
Delegate=yes
EOF
cat > /etc/systemd/system/docker.service <<'EOF'
[Unit]
Description=Pinned Engine for the disposable G3 guest
Requires=containerd.service
After=network.target containerd.service

[Service]
Type=notify
Environment=PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/usr/local/bin/dockerd --host=unix:///var/run/docker.sock --exec-root=/run/docker --containerd=/run/containerd/containerd.sock --bridge=none --iptables=false --ip6tables=false
Delegate=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable docker.service
if ! systemctl start docker.service; then
    journalctl --boot --unit containerd.service --unit docker.service --no-pager
    exit 1
fi
if bash "$0" verify >/dev/null; then
    exit 0
fi
journalctl --boot --unit containerd.service --unit docker.service --no-pager
exit 1
