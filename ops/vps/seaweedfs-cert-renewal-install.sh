#!/usr/bin/env bash
# Installation book for the release staged by the privileged executor installer.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin
export LC_ALL=C

commit=${1:-}
if [[ $# != 1 || ! "$commit" =~ ^[0-9a-f]{40}$ || $EUID != 0 ]]; then
    echo 'Usage (root): seaweedfs-cert-renewal-install.sh <approved full commit>' >&2
    exit 2
fi

release=$(cd -- "$(dirname -- "$0")" && pwd -P)
if [[ "${release##*/}" != "$commit" ]]; then
    echo 'Staged book revision does not match the approval' >&2
    exit 2
fi
name=ouf-seaweedfs-cert-renewal
dest=/opt/ouf-seaweedfs-cert-renewal
state=/var/lib/ouf-seaweedfs-cert-renewal
unit_dir=/etc/systemd/system
units=("$name.service" "$name.timer")
sources=(main.py change.py rotation.py common.py certs.py site_profile.py probes.py java_tls.py stores.py s3get.py)

stage=$(mktemp -d "${dest%/*}/.$name.XXXXXXXX")
staged_unit=
cleanup() {
    # Never leave the timer without its code if the replacement stops halfway.
    if [[ ! -e "$dest" && -d "$stage/previous" ]]; then
        mv -T -- "$stage/previous" "$dest"
    fi
    if [[ -n "$staged_unit" ]]; then
        rm -f -- "$staged_unit"
    fi
    rm -rf -- "$stage"
}
trap cleanup EXIT

mkdir "$stage/code"
for file in "${sources[@]}" TlsProbe.class; do
    install -m 0600 "$release/$file" "$stage/code/$file"
done
/usr/bin/python3 -I -B - "$stage/code" <<'PY'
from pathlib import Path
import sys

code = Path(sys.argv[1])
sys.path.insert(0, str(code))
import site_profile as site
from java_tls import verify_probe
from main import CONFIG

verify_probe(code)
site.configure(CONFIG)
site.inspect(site.CLIENTS[0])
PY
for target in "$dest" "${units[@]/#/$unit_dir/}"; do
    if [[ -L "$target" ]]; then
        echo 'Installed path is a symbolic link' >&2
        exit 2
    fi
done
if [[ ! -e "$state" ]]; then
    mkdir -m 0755 "$state"
fi

# A running cycle holds this lock on the state directory. Let it finish.
flock -w 300 "$state" true
# These checks only read the live TLS/S3 bindings. An interrupted rotation has nothing to check
# yet: the release being installed closes it on its first cycle.
if [[ ! -e "$state/pending.json" ]]; then
    /usr/bin/python3 -I -B -u "$stage/code/main.py" --check
fi
exec 9<"$state"
flock -w 60 9
if [[ -e "$dest" ]]; then
    mv -T -- "$dest" "$stage/previous"
fi
mv -T -- "$stage/code" "$dest"
for unit in "${units[@]}"; do
    staged_unit=$(mktemp "$unit_dir/.$name.XXXXXXXX")
    install -m 0644 "$release/$unit" "$staged_unit"
    mv -T -- "$staged_unit" "$unit_dir/$unit"
    staged_unit=
done
exec 9<&-
systemd-analyze verify "$unit_dir/${units[0]}" "$unit_dir/${units[1]}"
systemctl daemon-reload
systemctl enable "$name.timer"
# Restarting applies an updated schedule and starts the first cycle.
systemctl restart "$name.timer"
systemctl is-enabled --quiet "$name.timer"
systemctl is-active --quiet "$name.timer"
printf 'SEAWEEDFS_CERT_RENEWAL_INSTALLED %s\n' "$commit"
