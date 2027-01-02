#!/bin/sh
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset DOCKER_HOST DOCKER_CONTEXT
cd "$(dirname "$0")"
test "$(id -u)" = 0 || { echo "Eseguire da root" >&2; exit 2; }
# The operator verifies the SHA256SUMS digest out of band before executing this script.
sha256sum --strict --quiet -c SHA256SUMS || exit 2
# Git itself is part of machine.py's offline transaction.
test "$#" -le 1 || exit 2
case "${1-}" in
    --piano-postgres) ;;
    --con-copia)
        test -x /usr/local/sbin/ouf-copia || { echo "Copia non disponibile. Verificare il sito installato." >&2; exit 2; }
        /usr/local/sbin/ouf-copia prima --con-copia
        shift ;;
    "")
        if test -x /usr/local/sbin/ouf-copia; then
            /usr/local/sbin/ouf-copia prima
        elif test -f /opt/ouf-a2/profile.json; then
            echo "Nessuna copia recente verificabile. Preparare ouf-copia per usare --con-copia." >&2
        fi ;;
    *) exit 2 ;;
esac
python3 -I -B - "$@" <<'PY'
from pathlib import Path
import os, subprocess, sys, tarfile, tempfile
with tempfile.TemporaryDirectory(dir="/opt") as temp:
    with tarfile.open("sorgenti/avvio.tar") as archive:
        archive.extractall(temp, filter="data")
    for path in Path(temp).rglob("*"):
        if path.is_symlink():
            sys.exit(2)
        path.chmod(0o700 if path.is_dir() else 0o600)
    sys.exit(subprocess.call([sys.executable, "-I", "-B", temp+"/scripts/a5/destinazione.py", *sys.argv[1:]], timeout=9000))
PY
