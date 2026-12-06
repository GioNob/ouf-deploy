#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive

apt-get -o Acquire::Retries=3 update
apt-get install -y --no-install-recommends ca-certificates curl hyperv-daemons iptables nftables

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
download() {
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 "$1" --output "$2"
}

# Use the release artifacts qualified by the repository's D-115 VM workflow.
docker=docker-29.8.1.tgz
download "https://download.docker.com/linux/static/stable/x86_64/$docker" "$docker"
printf '%s  %s\n' d8db66739d2e28d4933786d73e918d9be643a67fbd835db1bf740d650a259e70 "$docker" | sha256sum --check --strict -

runtime=containerd-static-2.3.5-linux-amd64.tar.gz
url="https://github.com/containerd/containerd/releases/download/v2.3.5/$runtime"
download "$url" "$runtime"
download "$url.sha256sum" "$runtime.sha256sum"
read -r digest _ < "$runtime.sha256sum"
printf '%s\n' "$digest" | grep -Eq '^[0-9a-f]{64}$'
printf '%s  %s\n' "$digest" "$runtime" | sha256sum --check --strict -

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
test "$(docker version --format '{{.Server.Version}}')" = 29.8.1
runtime_version=$(docker version --format '{{range .Server.Components}}{{if eq .Name "containerd"}}{{.Version}}{{end}}{{end}}')
printf '%s\n' "$runtime_version" | grep -Eq '^v?2[.]3[.]5$'
install -m 0644 /dev/null /run/a5-docker-ready
