"""Operazioni della sola unità locale senza rete né accesso ai moduli."""
import json
import os
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import certs
from common import need, file, sha, sync_dir, private_dir


def commit(path):
    with path.open("rb") as stream:
        os.fsync(stream.fileno())


def check_permissions(key):
    private_dir(key.parent)
    info = file(key).stat()
    if os.name == "posix":
        need(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o077, "CA_KEY_CUSTODY")


def execute(key, state, job):
    private_dir(state)
    check_permissions(key)
    token = job["attempt"]
    need(re.fullmatch("[a-f0-9]{64}", token), "INVALID_ATTEMPT")
    home = key.parent / ("rotation-" + token)
    candidate, previous = home/"issuer.key", home/"old.key"
    links = key.stat().st_nlink
    need(links == 1 or (links == 2 and any(p.exists() and file(p).samefile(key)
                                          for p in (candidate, previous))), "CA_KEY_LINK")
    old, new = state/"previous.pem", state/"successor.pem"
    action = job["action"]
    if action == "create":
        need(sha(file(old)) == job["old"], "OLD_CA_CHANGED")
        certs.check_key(old, file(key))
        if not home.exists():
            with tempfile.TemporaryDirectory(dir=key.parent) as tmp:
                stage = Path(tmp)/"pair"
                stage.mkdir(mode=0o700)
                certs.create_authority(stage, "OUF " + token[:20], job["days"])
                for path in stage.iterdir():
                    commit(path)
                sync_dir(stage)
                stage.rename(home)
                sync_dir(key.parent)
        private_dir(home)
        certs.check_key(file(home/"ca.pem"), file(candidate))
        tmp = state/"successor.tmp"
        tmp.unlink(missing_ok=True)
        with tmp.open("xb") as out:
            out.write((home/"ca.pem").read_bytes())
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, new)
        sync_dir(state)
        return
    need(sha(file(old)) == job["old"] and sha(file(new)) == job["new"], "CA_CHANGED")
    if action == "pause":
        private_dir(home)
        if previous.exists():
            certs.check_key(old, file(previous))
            certs.check_key(new, file(key))
            if not candidate.exists():
                os.link(key, candidate)
                sync_dir(home)
            need(file(candidate).samefile(key), "CA_KEY_LINK")
            os.replace(previous, key)
            sync_dir(key.parent)
            sync_dir(home)
        certs.check_key(new, file(candidate))
        certs.check_key(old, file(key))
        return
    if action == "activate":
        private_dir(home)
        if not previous.exists():
            certs.check_key(old, file(key))
            os.link(key, previous)
            sync_dir(home)
        certs.check_key(old, file(previous))
        if candidate.exists():
            certs.check_key(new, file(candidate))
            if candidate.samefile(key):  # interrupted pause before the swap
                candidate.unlink()
            else:
                os.replace(candidate, key)
            sync_dir(key.parent)
            sync_dir(home)
        certs.check_key(new, file(key))
        return
    need(action in ("finish", "revert"), "UNKNOWN_CA_ACTION")
    if home.exists():
        private_dir(home)
        if action == "revert" and previous.exists():
            certs.check_key(old, file(previous))
            os.replace(previous, key)
            sync_dir(key.parent)
        certs.check_key(old if action == "revert" else new, file(key))
        for path in (previous, candidate, home/"ca.pem", home/"openssl.cnf"):
            path.unlink(missing_ok=True)
        sync_dir(home)
        home.rmdir()
        sync_dir(key.parent)
    certs.check_key(old if action == "revert" else new, file(key))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        folder = Path(sys.argv[2])
        execute(Path(sys.argv[1]), folder, json.loads(file(folder/"custody.job").read_bytes()))
    except Exception as error:
        print(type(error).__name__, file=sys.stderr)
        sys.exit(75)
