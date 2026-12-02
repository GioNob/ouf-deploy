#!/usr/bin/env bash
# Offline delivery from a trusted local checkout at an operator-approved pin.
set -euo pipefail
umask 077

if [[ $EUID != 0 || ${OUF_PYTHON:-} != /* ]]; then
  echo 'R3_G3_DELIVERY_ROOT_AND_ABSOLUTE_PYTHON_REQUIRED' >&2
  exit 2
fi

export PATH=/usr/bin:/bin
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec "$OUF_PYTHON" -I -B "$here/r3-g3-delivery.py" "$@"
