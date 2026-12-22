#!/usr/bin/env bash
# D-107 entry for the v40 wrappers and the sealed quota books.
set -euo pipefail
umask 077

case "${1:-}:${2:-}" in
  issue:*|upgrade:*) ;;
  *) exit 2 ;;
esac
[[ $EUID == 0 && ${2:-} =~ ^[1-9][0-9]{0,2}$ ]] || exit 2
delivery=${OUF_R3_QUOTA_DELIVERY:?}
manifest=${OUF_R3_QUOTA_MANIFEST_SHA256:?}
python=${OUF_R3_QUOTA_PYTHON:?}
python_sha256=${OUF_R3_QUOTA_PYTHON_SHA256:?}
[[ $delivery == /* && $python == /* && $manifest =~ ^[0-9a-f]{64}$ &&
   $python_sha256 =~ ^[0-9a-f]{64}$ ]] || exit 2
printf '%s  %s\n' "$python_sha256" "$python" | sha256sum --check --status
for (( ; ; )); do
  [[ ! -L $delivery && -d $delivery ]] || exit 2
  read -r uid gid mode < <(stat -c '%u %g %a' -- "$delivery")
  (( uid == 0 && gid == 0 && (8#$mode & 8#022) == 0 )) || exit 2
  [[ $delivery == / ]] && break
  delivery=$(dirname -- "$delivery")
done
cd -- "$OUF_R3_QUOTA_DELIVERY"
unsafe=$(find . \( -type l -o ! -user root -o ! -group root -o -perm /022 -o ! \( -type d -o -type f \) \) -print -quit)
[[ -z $unsafe && -f SHA256SUMS ]] || exit 2
printf '%s  %s\n' "$manifest" SHA256SUMS | sha256sum --check --status
[[ $(find . -type f | wc -l) -eq $(($(wc -l < SHA256SUMS) + 1)) ]] || exit 2
sha256sum --check --strict --status SHA256SUMS
exec "$python" -I -B scripts/semantic-provider-quota-r3-book.py "$@"
