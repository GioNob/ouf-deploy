#!/usr/bin/env bash
# Worker of installer-seed.guest.py runner. The custodian supplies stdin once.
set +x
set -euo pipefail
umask 077
fail() { echo RUNNER_HELD >&2; exit 1; }
[[ $# == 7 && $EUID != 0 && ! -t 0 ]] || fail
account=$1 repository=$2 unit=$3 name=$4 label=$5 directory=$6 archive=$7
[[ $(uname -sm) == 'Linux x86_64' && $(id -un) == "$account" ]] || fail
[[ $(id -Gn) == "$account" && ! -w /run/docker.sock && ! -w /var/run/docker.sock ]] || fail
[[ $(pwd -P) == "$directory" && $HOME == "$directory" && ! -L $directory ]] || fail
[[ $(findmnt -n -M "$directory" -o FSTYPE) == tmpfs ]] || fail
grep -Fqx "0::/system.slice/$unit" /proc/self/cgroup || fail
[[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}$ && $label =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}$ ]] || fail
case ${label,,} in self-hosted|linux|windows|macos|x64|x86|arm|arm64) fail ;; esac
[[ $repository =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*/[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || fail
[[ -z $(ls -A) ]] || fail
export TMPDIR="$directory"
# Custodian stages the pinned Linux x64 runner archive outside the private mount.
printf '%s\n' "70920811a4f8ad4328818682bca5c6469c1c942fab52448868071d0063816613  $archive" | sha256sum -c - --status || fail
tar -xzf "$archive" </dev/null
./bin/Runner.Listener --version </dev/null >/dev/null
# config.sh's noninteractive token flag would expose the token in argv.
# Answer only the registration prompt on a private terminal. Never relay its log.
python3 -I -B - "$repository" "$name" "$label" 3<&0 <<'PY'
import errno, json, os, pty, re, signal, sys
from pathlib import Path

def register():
    repo, name, label = sys.argv[1:]
    url = "https://github.com/" + repo
    with os.fdopen(3, "rb") as stream:
        token = stream.read(1025).removesuffix(b"\n")
    if not re.fullmatch(rb"[A-Za-z0-9_.-]{1,1023}", token):
        raise ValueError
    child, master = pty.fork()
    if not child:
        os.execv("./config.sh", ["./config.sh", "--ephemeral", "--disableupdate",
                 "--url", url, "--name", name, "--labels", label, "--work", "_work"])
    signal.alarm(180)
    pending = b""
    sent = False
    try:
        while True:
            try:
                data = os.read(master, 4096)
            except OSError as error:
                if error.errno == errno.EIO:
                    break
                raise
            if not data:
                break
            pending = (pending + data.lower())[-4096:]
            if b"enter registration token:" in pending:
                if sent:
                    raise ValueError
                if os.write(master, token + b"\r") != len(token) + 1:
                    raise ValueError
                sent, pending = True, b""
            elif sent and b"enter the name of the runner group" in pending:
                os.write(master, b"\r")
                pending = b""
    finally:
        os.close(master)
    if os.waitpid(child, 0)[1] or not sent:
        raise ValueError
    signal.alarm(0)
    cfg = json.loads(Path(".runner").read_bytes())
    if (cfg["agentName"] != name or cfg["gitHubUrl"].rstrip("/") != url
            or cfg["ephemeral"] is not True or cfg["workFolder"] != "_work"):
        raise ValueError

try:
    register()
except Exception:
    sys.exit("RUNNER_REGISTRATION_HELD")
PY
exec ./run.sh </dev/null
