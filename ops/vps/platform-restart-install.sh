#!/usr/bin/env bash
# Run from a trusted local checkout, as root. Python is supplied by the operator.
set -euo pipefail
umask 077
# Claude fills this delivery commit after review (D-001).
C=50fae370b096aa9742a79064d033b24c4691584d
[[ $C =~ ^[0-9a-f]{40}$ && $C != 0000000000000000000000000000000000000000 ]] ||
  { echo 'Pin della consegna mancante' >&2; exit 2; }
[[ ${OUF_PYTHON-} == /* && -x $OUF_PYTHON ]] ||
  { printf '%s\n' 'HELD PLATFORM_PYTHON_REQUIRED' >&2; exit 2; }
[[ $EUID == 0 ]] || { printf '%s\n' 'HELD PLATFORM_ROOT_REQUIRED' >&2; exit 2; }
if [[ ${1:-} == operate ]]; then
  [[ ${OUF_OPERATOR_PIN:-} == "$C" ]] || { echo 'Pin operatore diverso' >&2; exit 2; }
fi
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
# Whole packages: install.py alone knows which files enter the boot archive.
files=(scripts/platform-restart.py ops/vps/systemd/ouf-platform-start.service
       tools/platform_restart tools/module_release tools/cert_autorenew
       tools/site_profile tools/analysis_mandate_deploy tools/row_model_profiles)
export GIT_ALLOW_PROTOCOL='' GIT_NO_LAZY_FETCH=1
git --no-replace-objects -C "$repo" diff --quiet "$C" -- "${files[@]}" || { echo 'Hash della consegna diverso' >&2; exit 1; }
git --no-replace-objects -C "$repo" archive "$C" -- "${files[@]}" | tar -x -C "$stage"
env -i LC_ALL=C PATH="$(getconf PATH)" "$OUF_PYTHON" -I -B "$stage/tools/platform_restart/install.py" "$C" "$@"
