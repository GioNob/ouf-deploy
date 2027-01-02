#!/usr/bin/env bash
# The installation takes docker-proxy from the static Docker archive and mounts it in the
# storage container. The runner package can ship a dynamic one, which cannot start there.
set -euo pipefail
sha=d8db66739d2e28d4933786d73e918d9be643a67fbd835db1bf740d650a259e70
grep -q "docker_sha=$sha" scripts/a5/install-docker.sh
curl -q --fail --silent --show-error --location --proto '=https' --retry 4 \
  https://download.docker.com/linux/static/stable/x86_64/docker-29.8.1.tgz --output "$RUNNER_TEMP/docker.tgz"
echo "$sha  $RUNNER_TEMP/docker.tgz" | sha256sum -c
tar -xzf "$RUNNER_TEMP/docker.tgz" -C "$RUNNER_TEMP" docker/docker-proxy
sudo install -m 755 "$RUNNER_TEMP/docker/docker-proxy" /usr/bin/docker-proxy
