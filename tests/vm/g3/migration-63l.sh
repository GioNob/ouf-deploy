#!/usr/bin/env bash
set -euo pipefail
# Replace these phase entry points when the 63l transaction is available.
case "$1" in
    pre) echo '63l required: cut after staged nft readback and immediately before the pointer CAS' >&2 ;;
    post) echo '63l required: inspect g2 boot, resume the same approved CAS, then upgrade and finalize' >&2 ;;
    *) exit 2 ;;
esac
exit 1
