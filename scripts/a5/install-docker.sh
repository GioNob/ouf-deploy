#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive

case $# in
    0) docker_version=29.8.1; runtime_version=2.3.5 ;;
    11)
        docker_version=$1; runtime_version=$4
        docker_url=$2; docker_sha=$3; runtime_url=$5; runtime_sha=$6
        ;;
    *) exit 2 ;;
esac
apt-get -o Acquire::Retries=3 update
if [ "$#" -eq 11 ]; then
    apt-get install -y --no-install-recommends "git=$7" "gh=$8" "openssl=$9" \
        "sudo=${10}" "util-linux=${11}" ca-certificates curl hyperv-daemons iptables nftables
else
    apt-get install -y --no-install-recommends ca-certificates curl hyperv-daemons iptables nftables
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
download() {
    curl -q --fail --silent --show-error --location --proto '=https' --tlsv1.2 "$1" --output "$2"
}

docker=docker-$docker_version.tgz
runtime=containerd-static-$runtime_version-linux-amd64.tar.gz
if [ "$#" -eq 0 ]; then
    # Legacy D-115 lab only.
    docker_url="https://download.docker.com/linux/static/stable/x86_64/$docker"
    docker_sha=d8db66739d2e28d4933786d73e918d9be643a67fbd835db1bf740d650a259e70
    runtime_url="https://github.com/containerd/containerd/releases/download/v$runtime_version/$runtime"
    download "$runtime_url.sha256sum" "$runtime.sha256sum"
    read -r runtime_sha _ < "$runtime.sha256sum"
fi
printf '%s\n' "$docker_sha" | grep -Eq '^[0-9a-f]{64}$'
printf '%s\n' "$runtime_sha" | grep -Eq '^[0-9a-f]{64}$'
download "$docker_url" "$docker"
download "$runtime_url" "$runtime"
printf '%s  %s\n' "$docker_sha" "$docker" | sha256sum --check --strict -
printf '%s  %s\n' "$runtime_sha" "$runtime" | sha256sum --check --strict -

tar -xzf "$docker"
tar -xzf "$runtime"
install -m 0755 docker/docker docker/dockerd docker/docker-init docker/docker-proxy docker/runc /usr/bin/
install -m 0755 bin/containerd bin/containerd-shim-runc-v2 bin/ctr /usr/local/bin/

cat >/etc/systemd/system/containerd.service <<'EOF'
[Unit]
Description=containerd container runtime
After=network.target

[Service]
Type=notify
ExecStart=/usr/local/bin/containerd
Delegate=yes
KillMode=process
Restart=always
RestartSec=5s
UMask=0022

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/docker.service <<'EOF'
[Unit]
Description=Docker Engine
Requires=containerd.service
After=network-online.target containerd.service
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/bin/dockerd --containerd=/run/containerd/containerd.sock
Delegate=yes
KillMode=process
Restart=on-failure
RestartSec=5s
UMask=0022

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now containerd.service docker.service
test "$(docker version --format '{{.Server.Version}}')" = "$docker_version"
observed=$(docker version --format '{{range .Server.Components}}{{if eq .Name "containerd"}}{{.Version}}{{end}}{{end}}')
test "${observed#v}" = "$runtime_version"
install -m 0644 /dev/null /run/a5-docker-ready
