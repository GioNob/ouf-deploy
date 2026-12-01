#!/usr/bin/env bash
# OCI admission fixture for the two disposable R3 containers in this VM.
set -euo pipefail
for arg in "$@"; do
    if [[ "$arg" == create ]]; then
        /usr/bin/python3 -I -B /var/lib/g3-vm/scenario.py admit
        break
    fi
done
PATH=/usr/sbin:/usr/bin:/sbin:/bin exec runc "$@"
