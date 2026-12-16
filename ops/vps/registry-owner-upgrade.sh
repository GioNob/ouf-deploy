#!/usr/bin/env bash
# Governed upgrade of the Registry credential worker (task-30b, D-031; task-155, D-155).
# The installation to replace is read from the global fence: no hash to copy.
# Uso:  bash registry-owner-upgrade.sh prepare <attempt>
#       bash registry-owner-upgrade.sh apply <reviewPath> <approvedSha256>
#         preflight, issue, install and start in one run. Giving the hash printed by
#         prepare IS the approval of that exact review; nothing is asked on screen.
#       bash registry-owner-upgrade.sh preflight|issue|install|start <reviewPath> <approvedSha256>
#       bash registry-owner-upgrade.sh rollback-plan <reviewPath> <reviewSha256>
#       bash registry-owner-upgrade.sh rollback-apply <reviewPath> <reviewSha256> <planSha256>
set -euo pipefail
umask 077

clean() { printf %s "${1:-}" | tr -d "[:space:]"; }
mode=$(clean "${1:-}")
a2=$(clean "${2:-}")
a3=$(clean "${3:-}")
a4=$(clean "${4:-}")
hex() { [[ "$1" =~ ^[0-9a-f]{64}$ ]] || { echo "atteso sha256 (ricevuti ${#1} caratteri)" >&2; exit 2; }; }
review() {
  [[ "$a2" =~ ^/etc/ouf/deploy-snapshots/[A-Za-z0-9._/-]+/review\.json$ ]] \
    || { echo "atteso il path della review (ricevuti ${#a2} caratteri)" >&2; exit 2; }
  hex "$a3"
}
case "$mode" in
  prepare) [[ "$a2" =~ ^[1-9]$ ]] || { echo 'uso: prepare <attempt 1-9>' >&2; exit 2; } ;;
  apply|preflight|issue|install|start|rollback-plan) review ;;
  rollback-apply) review; hex "$a4" ;;
  *) echo 'uso: prepare | apply | preflight | issue | install | start | rollback-plan | rollback-apply' >&2; exit 2 ;;
esac

# Claude fills C and the input hashes after review and commit (D-001).
# Every input is pinned; gzip output depends on zlib, so the capsule bytes are not.
C=0000000000000000000000000000000000000000
B=b58884f8a5775a8288318231f7c14d7aba55c76db666b1f451cf8e8d40cfdb62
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
get ddd1a425decb0bf6ad2661831dc8160b0580c3d097f55e198cddcef0881cefb1 "$O/contract.py"
get 150edd1e18c3485376e12c0c7df355c7c2e6a0c063e1c29e9c17d81783984455 "$O/guard.py"
get 5507e3e67bf8b6248cd2875217176bc887703fe051d8d42d875743b514f32cb7 "$O/durable.py"
get 7b14fdb76b834b800478e49c78b7925e879e37dceeb7ea5fbdb52556d7022990 "$O/adapter.py"
get 9b4360b51aad4ad9518ca39985093862de97cfb211e1a43a4dcff73ecc0a02a1 "$O/service.py"
get d8ea7d0fc3a7adf9709fc9d29d8260c32325e501a17087914ff815f67e4f2585 "$O/installation.py"
get f4c74a2ab8a08929d0cc11d60a4aca33c68cdf6839b5c517d3996ab43a4644aa "$O/upgrade.py"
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
    for action in preflight issue install start; do run "upgrade-$action" "$a2" "$a3"; done
    ;;
  preflight) run upgrade-preflight "$a2" "$a3" ;;
  issue) run upgrade-issue "$a2" "$a3" ;;
  install) run upgrade-install "$a2" "$a3" ;;
  start) run upgrade-start "$a2" "$a3" ;;
  rollback-plan) run upgrade-rollback "$a2" "$a3" ;;
  rollback-apply) run upgrade-rollback "$a2" "$a3" "$a4" ;;
esac
