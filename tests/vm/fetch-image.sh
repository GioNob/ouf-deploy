#!/usr/bin/env bash
set -euo pipefail
cd "${VM_WORK:?}"
base=https://cloud.debian.org/images/cloud/trixie/latest
file=debian-13-generic-amd64.qcow2
fetch() {
    curl --proto '=https' --proto-redir '=https' --fail --silent --show-error \
        --location --retry 2 --connect-timeout 10 --max-time 150 "$base/$1" -o "$2"
}

# Trust only image-publisher keys from the authenticated distribution package.
mkdir -m 700 gnupg
gpg --homedir "$PWD/gnupg" --no-default-keyring \
    --keyring /usr/share/keyrings/debian-role-keys.gpg \
    --export 'Debian Cloud' 'Debian CD' '<debian-cloud@lists.debian.org>' \
    '<debian-cd@lists.debian.org>' > publishers.gpg
test -s publishers.gpg
verify=(gpgv --keyring "$PWD/publishers.gpg" --status-fd 3)
fetch SHA512SUMS SHA512SUMS
if grep -qx -- '-----BEGIN PGP SIGNED MESSAGE-----' SHA512SUMS; then
    "${verify[@]}" --output authenticated SHA512SUMS 3>signature.status
else
    fetch SHA512SUMS.sign signature || fetch SHA512SUMS.asc signature || fetch SHA512SUMS.sig signature
    "${verify[@]}" signature SHA512SUMS 3>signature.status
    cp SHA512SUMS authenticated
fi
awk -v name="$file" '{ f=$2; sub(/^\*/, "", f); sub(/^\.\//, "", f) }
    f==name && length($1)==128 && $1 ~ /^[[:xdigit:]]+$/ { print $1 "  " name; n++ }
    END { if(n!=1) exit 1 }' authenticated > image.sha512
fetch "$file" "$file"
sha512sum --check --strict image.sha512
cp image.sha512 signature.status "${VM_RESULTS:?}/"
