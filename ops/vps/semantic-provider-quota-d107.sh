#!/usr/bin/env bash
# Run from the reviewed, hash-verified, root-owned delivery on the VPS.
set -euo pipefail
umask 077

case "${1:-}" in
  plan|stage|a2-plan|a2-stage|b1-plan|b1-stage|projection|activate|verify-return|read|apply|return|reconcile) ;;
  *) echo 'uso: semantic-provider-quota-d107.sh plan|stage|a2-plan|a2-stage|b1-plan|b1-stage|projection|activate|verify-return|read|apply|return|reconcile [argomenti]' >&2; exit 2 ;;
esac

delivery=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
python=/usr/bin/python3.13
printf '%s  %s\n' 889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9 "$python" \
  | sha256sum --check --status
exec "$python" -I -B "$delivery/scripts/semantic-provider-quota.py" "$@"
