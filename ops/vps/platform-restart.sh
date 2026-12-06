#!/usr/bin/env bash
# Use the installed profile with the pinned, hash-verified delivery.
set -euo pipefail
umask 077
# Claude fills the same delivery pin as the install runbook (D-001).
C=ad9c704aa0aa733082b8620beeb1d7a2b67b601c
held() { printf 'HELD %s\n' "$1" >&2; exit 2; }
[[ $C =~ ^[0-9a-f]{40}$ && $C != 0000000000000000000000000000000000000000 ]] ||
  held PLATFORM_SOURCE_PIN_REQUIRED
python=${OUF_PYTHON-}
dest=${OUF_INSTALL_ROOT-}
if [[ ${1-} == --python ]]; then
  [[ $# -ge 4 && $3 == --dest ]] || held PLATFORM_BINDINGS_REQUIRED
  python=$2
  dest=$4
  shift 4
fi
[[ $python == /* && -x $python && $dest == /* && -d $dest ]] || held PLATFORM_BINDINGS_REQUIRED
mode=${1:-}
action=${2:-}
[[ $action == start || $action == stop ]] || held PLATFORM_ACTION_REQUIRED
args=(operate --dest "$dest" --operation "$mode" --action "$action")
case "$mode:$#" in
  plan:2) ;;
  apply:3) [[ $3 =~ ^[0-9a-f]{64}$ ]] || held PLATFORM_APPROVAL_REQUIRED; args+=(--plan-sha256 "$3");;
  apply:2) held PLATFORM_APPROVAL_REQUIRED ;;
  *) held PLATFORM_OPERATION_REQUIRED ;;
esac
[[ $EUID == 0 ]] || held PLATFORM_ROOT_REQUIRED
export OUF_PYTHON="$python" OUF_OPERATOR_PIN="$C"
exec bash "$(dirname -- "${BASH_SOURCE[0]}")/platform-restart-install.sh" "${args[@]}"
