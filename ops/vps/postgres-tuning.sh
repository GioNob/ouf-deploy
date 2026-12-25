#!/usr/bin/env bash
# Run as root from a root-custodied checkout. Every value is an argument, nothing is asked.
#   postgres-tuning.sh PYTHON PROFILE plan
#   postgres-tuning.sh PYTHON PROFILE apply|restart|verify|close PLAN_SHA256
#   postgres-tuning.sh PYTHON PROFILE rollback PLAN_SHA256 [--restart]
set -euo pipefail
umask 077
# Claude fills this delivery commit after review (D-001).
C=0000000000000000000000000000000000000000
held() { printf 'HELD %s\n' "$1" >&2; exit 2; }
[[ $C =~ ^[0-9a-f]{40}$ && $C != 0000000000000000000000000000000000000000 ]] || held SOURCE_PIN_REQUIRED
[[ $# -ge 3 && $1 == /* && -x $1 && $2 == /* ]] || held ARGUMENTS_REQUIRED
[[ $EUID == 0 ]] || held ROOT_REQUIRED
python=$1 profile=$2 mode=$3
shift 3
case "$mode:$#" in
  plan:0) args=(plan);;
  apply:1|restart:1|verify:1|rollback:1|close:1) args=("$mode" --plan-sha256 "$1");;
  rollback:2) [[ $2 == --restart ]] || held ARGUMENTS_REQUIRED; args=(rollback --plan-sha256 "$1" --restart);;
  *) held ARGUMENTS_REQUIRED;;
esac
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
files=(scripts/postgres-tuning.py tools/postgres_tuning/{__init__,sizing,host,operation}.py
       tools/platform_restart/{__init__,controller,docker,identity,profile}.py
       tools/capture/{__init__,contract}.py
       tools/module_release/{__init__,contract,frame,public_output,fingerprints}.py
       config/postgres-tuning/profile.schema.json)
for file in "${files[@]}"; do
  GIT_ALLOW_PROTOCOL='' GIT_NO_LAZY_FETCH=1 git --no-replace-objects -C "$repo" \
    cat-file blob "$C:$file" | cmp -s - "$repo/$file" || held "SOURCE_DIFFERS:$file"
done
exec env -i PATH="$(getconf PATH)" LC_ALL=C PYTHONUTF8=1 OUF_POSTGRES_TUNING_COMMIT="$C" \
  "$python" -I -B -X utf8 -X pycache_prefix=/dev/null "$repo/scripts/postgres-tuning.py" \
  --profile "$profile" "${args[@]}"
