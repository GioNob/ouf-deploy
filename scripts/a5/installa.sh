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
python3 -I -B - <<'PY'
from pathlib import Path
import os, subprocess, sys, tarfile, tempfile
with tempfile.TemporaryDirectory(dir="/opt") as temp:
    with tarfile.open("sorgenti/avvio.tar") as archive:
        archive.extractall(temp, filter="data")
    for path in Path(temp).rglob("*"):
        if path.is_symlink():
            sys.exit(2)
        path.chmod(0o700 if path.is_dir() else 0o600)
    sys.exit(subprocess.call([sys.executable, "-I", "-B", temp+"/scripts/a5/destinazione.py"], timeout=9000))
PY
