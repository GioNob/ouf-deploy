#!/usr/bin/env bash
# Use a root-custodied checkout. The read-only plan needs no staging directory.
set -euo pipefail
umask 077
C=0000000000000000000000000000000000000000
[[ $C =~ ^[0-9a-f]{40}$ && $C != 0000000000000000000000000000000000000000 ]] ||
  { echo 'Pin della consegna mancante' >&2; exit 2; }
[[ $EUID == 0 && ${OUF_PYTHON:?absolute Python 3.13 executable} == /* ]]
profile=${OUF_CAPTURE_PROFILE:?absolute private capture profile}
case "${1:-}" in
  propone) [[ $# == 1 ]]; args=(propone)
    if [[ -n ${OUF_CAPTURE_SEED:-} ]]; then args+=(--seed "$OUF_CAPTURE_SEED"); fi;;
  published) [[ $# == 1 ]]; args=(published "$profile");;
  apply) if [[ $# == 1 ]]; then args=(apply "$profile" --approved "${OUF_CAPTURE_APPROVED:?approved plan}")
    else [[ $# == 2 && $2 =~ ^[0-9a-f]{64}$ ]]; args=(apply "$profile" --plan-sha256 "$2"); fi;;
  plan) [[ $# == 1 ]]; args=(plan "$profile");;
  --measure) [[ $# == 1 ]]; args=(plan "$profile" --measure);;
  status) [[ $# == 2 && $2 =~ ^[0-9a-f]{64}$ ]]; args=("$1" "$profile" --plan-sha256 "$2");;
  retire) [[ $# == 3 && $2 =~ ^[0-9a-f]{64}$ && $3 =~ ^[0-9a-f]{64}$ ]]
    args=(retire "$profile" --plan-sha256 "$2" --manifest-sha256 "$3");;
  *) exit 2;;
esac
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
files=(scripts/capture.py tools/capture/{__init__,contract,host,plan,apply,verify,survey,live,transfer,lab,proposal}.py
       tools/platform_restart/{__init__,profile}.py tools/privileged_executor/host-register.json
       config/capture-profile-v2.example.json
       contracts/{capture-profile,configuration-register}-v1.schema.json)
for file in "${files[@]}"; do
  GIT_ALLOW_PROTOCOL='' GIT_NO_LAZY_FETCH=1 git --no-replace-objects -C "$repo" \
    cat-file blob "$C:$file" | cmp -s - "$repo/$file" || { echo 'Blob diverso' >&2; exit 2; }
done
exec env -i PATH="$(getconf PATH)" LC_ALL=C OUF_CAPTURE_COMMIT="$C" \
  "$OUF_PYTHON" -I -B -X pycache_prefix=/dev/null "$repo/scripts/capture.py" "${args[@]}"
