#!/usr/bin/env bash
# Linux, dedicated empty local Engine, root, local images only. No host ports.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
[[ $EUID = 0 && $# = 4 ]] || { echo "usage: $0 postgres keycloak etcd apisix" >&2; exit 2; }
export PYTHONPATH='tests;.'
python -B tests/integration/salvataggio_docker.py "$@"
