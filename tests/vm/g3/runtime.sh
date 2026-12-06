#!/usr/bin/env bash
# OCI admission fixture for the two disposable R3 containers in this VM.
set -euo pipefail
admit_create() {
    local log= reason status
    while (( $# )); do
        case "$1" in
            --log|--root|--log-format|--rootless|--criu)
                (( $# >= 2 )) || return 0
                if [[ "$1" == --log ]]; then log=$2; fi
                shift
                ;;
            --log=*) log=${1#*=} ;;
            create)
                if reason=$(/usr/bin/python3 -I -B /var/lib/g3-vm/scenario.py admit 2>&1); then
                    return 0
                else
                    status=$?
                fi
                printf '%s\n' "$reason" >&2
                if [[ -n "$log" ]]; then
                    # The shim decodes runc's JSON log when create fails.
                    /usr/bin/python3 -I -B -c 'import json, sys; print(json.dumps({"level": "error", "msg": sys.argv[1]}))' \
                        "$reason" >> "$log" || printf 'Could not write OCI runtime log\n' >&2
                fi
                return "$status"
                ;;
            -*) ;;
            *) return 0 ;;
        esac
        shift
    done
}
admit_create "$@"
if test -x /usr/local/bin/runc; then
    exec /usr/local/bin/runc "$@"
fi
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec runc "$@"
