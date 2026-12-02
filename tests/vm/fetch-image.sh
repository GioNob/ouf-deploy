#!/usr/bin/env bash
set -euo pipefail
# Debian publishes no OpenPGP signature for cloud images (only SHA512SUMS over HTTPS).
# The bench pins a dated image and its SHA-512, reviewed in this repository (D-114, 01/12/2026).
# To update: choose a new dated directory, copy the SHA-512 of the generic qcow2 from its SHA512SUMS.
release=20261130-2678
remote=debian-13-generic-amd64-20261130-2678.qcow2
sha512=34df5beb4e112480ee30c205083cc0890ca2b9f27471b15dcf183799c3c5a547ce0b5fa75fcf1447a353ba077a9da1fee2820ef147027a977c57ffc3f8fe7af0
file=debian-13-generic-amd64.qcow2
base=https://cloud.debian.org/images/cloud/trixie/$release
if [[ "${1:-}" == --sha512 ]]; then
  printf '%s\n' "$sha512"
  exit 0
fi

cd "${VM_WORK:?}"
printf '%s  %s\n' "$sha512" "$file" > image.sha512
if [[ ! -f "$file" ]] || ! sha512sum --check --strict image.sha512; then
  trap 'rm -f -- "$file.part"' EXIT
  curl --proto '=https' --proto-redir '=https' --fail --silent --show-error \
    --location --retry 2 --retry-all-errors --retry-max-time 600 \
    --connect-timeout 10 --max-time 300 "$base/$remote" -o "$file.part"
  printf '%s  %s\n' "$sha512" "$file.part" | sha512sum --check --strict
  mv -fT -- "$file.part" "$file"
fi
printf 'pinned %s %s %s\n' "$release" "$remote" "$sha512" > signature.status
cp image.sha512 signature.status "${VM_RESULTS:?}/"
