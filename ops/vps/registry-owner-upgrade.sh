#!/usr/bin/env bash
# Governed upgrade of the Registry credential worker (task-30b, D-031; task-155, D-155).
# The installation to replace is read from the global fence: no hash to copy.
# Uso:  bash registry-owner-upgrade.sh prepare <attempt>
#       bash registry-owner-upgrade.sh apply <reviewPath> <approvedSha256>
#         preflight, issue and install in one run. Giving the hash printed by
#         prepare IS the approval of that exact review; nothing is asked on screen.
#       bash registry-owner-upgrade.sh preflight|issue|install <reviewPath> <approvedSha256>
#         install hands over to a temporary systemd unit: a lost session changes
#         nothing. Run it again to read the outcome. Exit 0 only if v2 published.
set -euo pipefail
umask 077

clean() { printf %s "${1:-}" | tr -d "[:space:]"; }
mode=$(clean "${1:-}")
a2=$(clean "${2:-}")
a3=$(clean "${3:-}")
hex() { [[ "$1" =~ ^[0-9a-f]{64}$ ]] || { echo "atteso sha256 (ricevuti ${#1} caratteri)" >&2; exit 2; }; }
review() {
  [[ "$a2" =~ ^/etc/ouf/deploy-snapshots/[A-Za-z0-9._/-]+/review\.json$ ]] \
    || { echo "atteso il path della review (ricevuti ${#a2} caratteri)" >&2; exit 2; }
  hex "$a3"
}
case "$mode" in
  prepare) [[ "$a2" =~ ^[1-9]$ ]] || { echo 'uso: prepare <attempt 1-9>' >&2; exit 2; } ;;
  apply|preflight|issue|install) review ;;
  *) echo 'uso: prepare | apply | preflight | issue | install' >&2; exit 2 ;;
esac

# After review, replace only C with the full commit containing the pinned
# sources below (D-001). Keep the zero guard until that commit exists.
# Every input is pinned; gzip output depends on zlib, so the capsule bytes are not.
C=0000000000000000000000000000000000000000
B=512321c614a0988eab7de3b3448a6dfd46991e5759b7a6ebe5eb8142c944c933
[[ "$C" =~ ^[0-9a-f]{40}$ && "$C" != 0000000000000000000000000000000000000000 ]] \
  || { echo 'runbook non ancora fissato a un commit' >&2; exit 2; }
S=/etc/ouf/deploy-snapshots
R=https://raw.githubusercontent.com/GioNob/ouf-deploy/$C

work=$(sudo mktemp -d "$S/registry-owner-v2-source.XXXXXXXX")
sudo chmod 0700 "$work"
trap 'printf "OUF_REGISTRY_OWNER_UPGRADE_DELIVERY=%s\n" "$work"' EXIT

get() {
  sudo mkdir -p -m 0700 "$work/$(dirname "$2")"
  sudo curl --fail --silent --show-error --max-time 30 --proto '=https' --tlsv1.2 "$R/$2" -o "$work/$2"
  sudo chmod 0600 "$work/$2"
  printf '%s  %s\n' "$1" "$work/$2" | sudo sha256sum --check --status
}

O=tools/semantic_registry_operational_owner_v2
get "$B" scripts/build-registry-operational-owner-v2-capsule.py
get f7d5c566dc3bab63873970ed781682d65f18f10aa69b01b74c037c9e1780cb57 \
  releases/semantic-registry-checkpoint-successor-20261023.py
get 86e70b8cc043c6b5b44b186601d098e71c46130039fe9d35d3c1529adfc09a79 \
  tools/semantic_authority_mandates/mandates.py
get 86e9abe1a31024ef39fbed3b10973fef15fef3ab663d796fa9c2a1821e79ca67 "$O/core.py"
get ba60bec6b2ecca31b8a6078774d61f9da61bfdb1915b13ffed7a90c019eb7250 "$O/store.py"
get 55477db4fe83ca309a682af14b53e9a1c6c31528120099a52726ea0c5ca455d6 "$O/contract.py"
get f8ed8ff4763c16361665600eca2f35b3f31a2807a21091fd97d693df7db04683 "$O/authority.py"
get 5718cf12c08e263f792d2e8db4853f0f501d52afea881956c3fa547f16810187 "$O/guard.py"
get 18f8e1d279d56aeaa6c8dd3e617289133b078b6497d0e945838c8abe7035972e "$O/durable.py"
get 7b14fdb76b834b800478e49c78b7925e879e37dceeb7ea5fbdb52556d7022990 "$O/adapter.py"
get 9b4360b51aad4ad9518ca39985093862de97cfb211e1a43a4dcff73ecc0a02a1 "$O/service.py"
get 64bf63b4dd8891246528c889666b548cc77f2ebe6efd8525b73c85b576d6c6b0 "$O/installation.py"
get c9d46a45ef653ccc753b3857eaea932eb96f3cec7ac1f09c02a115786d7a4e9e "$O/upgrade.py"
get 99b0c647f7ca6182ce8287da095132c02084b8a527809d39a4a507a387377dc4 "$O/entry.py"

# Deterministic payload; the capsule bootstrap re-verifies payload and sources.
sudo /usr/bin/python3.13 -I -B "$work/scripts/build-registry-operational-owner-v2-capsule.py" \
  --source-commit "$C" --output "$work/capsule.py"
sudo chmod 0400 "$work/capsule.py"

run() { sudo /usr/bin/python3.13 -I -B -S "$work/capsule.py" "$@"; }
case "$mode" in
  prepare) run upgrade-prepare "$a2" ;;
  apply)
    # Each action stops the sequence when it refuses; preflight consumes nothing.
    for action in preflight issue install; do run "upgrade-$action" "$a2" "$a3"; done
    ;;
  preflight) run upgrade-preflight "$a2" "$a3" ;;
  issue) run upgrade-issue "$a2" "$a3" ;;
  install) run upgrade-install "$a2" "$a3" ;;
esac
