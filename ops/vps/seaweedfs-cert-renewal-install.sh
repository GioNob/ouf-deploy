#!/usr/bin/env bash
# Installation book for the approved release, run from the root-owned deploy clone.
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin
export LC_ALL=C

commit=${1:-}
if [[ $# != 1 || ! "$commit" =~ ^[0-9a-f]{40}$ || $EUID != 0 ]]; then
    echo 'Usage (root): seaweedfs-cert-renewal-install.sh <approved full commit>' >&2
    exit 2
fi

book=ops/vps/seaweedfs-cert-renewal-install.sh
component=tools/cert_autorenew
name=ouf-seaweedfs-cert-renewal
dest=/opt/$name
state=/var/lib/$name
unit_dir=/etc/systemd/system
units=("$name.service" "$name.timer")
sources=(main.py change.py rotation.py common.py certs.py site_profile.py probes.py java_tls.py stores.py s3get.py)

git show "$commit:$book" | cmp -s - "$book"
stage=$(mktemp -d "/opt/.$name.XXXXXXXX")
staged_unit=
cleanup() {
    if [[ -n "$staged_unit" ]]; then
        rm -f -- "$staged_unit"
    fi
    rm -rf -- "$stage"
}
trap cleanup EXIT

mkdir "$stage/code"
for file in "${sources[@]}" TlsProbe.java; do
    git show "$commit:$component/$file" > "$stage/code/$file"
done
env -i PATH="$PATH" LC_ALL=C javac --release 8 -d "$stage/code" "$stage/code/TlsProbe.java"
for unit in "${units[@]}"; do
    git show "$commit:ops/systemd/$unit" > "$stage/$unit"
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
systemctl is-active --quiet "$name.timer"
printf 'SEAWEEDFS_CERT_RENEWAL_INSTALLED %s\n' "$commit"
