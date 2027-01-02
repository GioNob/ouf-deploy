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
sources=(main.py deposit.py flow.py model.py ack.py change.py rotation.py common.py certs.py site_profile.py probes.py java_tls.py stores.py s3get.py)

stage=$(mktemp -d "${dest%/*}/.$name.XXXXXXXX")
staged_unit=
cleanup() {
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
for unit in "${units[@]}"; do
    install -m 0600 "$release/$unit" "$stage/$unit"
    if [[ -e "$unit_dir/$unit" || -L "$unit_dir/$unit" ]]; then
        [[ ! -L "$unit_dir/$unit" ]] && cmp -s "$stage/$unit" "$unit_dir/$unit" || {
            echo 'Installed unit differs from this release' >&2
            exit 2
        }
    fi
done
if [[ -e "$dest" || -L "$dest" ]]; then
    [[ -d "$dest" && ! -L "$dest" ]] && diff -qr "$stage/code" "$dest" >/dev/null || {
        echo 'Installed code differs from this release' >&2
        exit 2
    }
fi
if [[ ! -e "$state" ]]; then
    mkdir -m 0755 "$state"
fi

# These checks only read the live TLS/S3 bindings and can run before publishing the units.
/usr/bin/python3 -I -B -u "$stage/code/main.py" --check
if [[ ! -e "$dest" ]]; then
    mv -T -- "$stage/code" "$dest"
fi
for unit in "${units[@]}"; do
    if [[ ! -e "$unit_dir/$unit" ]]; then
        staged_unit=$(mktemp "$unit_dir/.$name.XXXXXXXX")
        install -m 0644 "$stage/$unit" "$staged_unit"
        mv -T -- "$staged_unit" "$unit_dir/$unit"
        staged_unit=
    fi
done
systemd-analyze verify "$unit_dir/${units[0]}" "$unit_dir/${units[1]}"
systemctl daemon-reload
systemctl enable --now "$name.timer"
systemctl is-enabled --quiet "$name.timer"
systemctl is-active --quiet "$name.timer"
printf 'SEAWEEDFS_CERT_RENEWAL_INSTALLED %s\n' "$commit"
