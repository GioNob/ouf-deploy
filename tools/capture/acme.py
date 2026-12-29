"""ACME in the encrypted v2 host-files stream. Restore only before first Caddy start."""
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import tempfile

from .contract import require

FAMILY = "caddy-acme"


def store(container):
    """Only the A5 pair of bind mounts, never an arbitrary path named 'acme'."""
    generation = container["name"].removesuffix("-caddy")
    if container["name"] == generation or not re.fullmatch("[a-z][a-z0-9-]{0,40}", generation):
        return None
    work = PurePosixPath("/srv")/generation/"servizi"
    mounts = {(kind, source, dest, bool(rw)) for kind, source, dest, rw in container["mounts"]}
    if {("bind", str(work/"caddy-data"), "/data", True),
        ("bind", str(work/"caddy"), "/etc/ouf", False)} <= mounts:
        return work/"caddy-data"
    return None


def key(path):
    parts = path.parts
    return (path.suffix == ".key" and
            ((len(parts) == 5 and parts[:2] == ("caddy", "certificates") and path.stem == parts[-2])
             or (len(parts) == 6 and parts[:2] == ("caddy", "acme") and parts[3] == "users")))


def restore(archive, index, source, target):
    """Caller supplies only host-files already authenticated by open_verified()."""
    require(not os.path.lexists(target) and not (target.parent/"caddy.json").exists(), "CADDY_ALREADY_PRESENT")
    prefix = source.as_posix().lstrip("/")+"/"
    files = {name.lstrip("/") for name, row in index.items() if row["family"] == FAMILY
             and name.lstrip("/").startswith(prefix)}
    keys = [name for name in files if name.endswith(".key")]
    require(keys and all(key(PurePosixPath(name.removeprefix(prefix))) for name in keys), "ACME_STORE_MISSING")
    for name in keys:
        certificate = name.startswith(prefix+"caddy/certificates/")
        require(name[:-4]+(".crt" if certificate else ".json") in files, "ACME_INCOMPLETE")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        stage = Path(tmp)/"data"
        stage.mkdir(mode=0o700)
        with tarfile.open(archive, "r:") as tar:
            for member in tar:
                if member.name not in files:
                    continue
                files.remove(member.name)
                path = PurePosixPath(member.name.removeprefix(prefix))
                require(member.isfile() and not path.is_absolute() and ".." not in path.parts
                        and path.parts[:1] == ("caddy",), "ACME_PATH")
                dest = stage.joinpath(*path.parts)
                dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with dest.open("xb") as out:
                    dest.chmod(0o600)
                    with tar.extractfile(member) as stream:
                        while chunk := stream.read(65536):
                            out.write(chunk)
                    out.flush()
                    os.fsync(out.fileno())
        require(not files and not os.path.lexists(target), "ACME_INCOMPLETE")
        if os.name == "posix":
            from platform_restart.profile import sync_dir
            for folder, _, _ in os.walk(stage, topdown=False):
                sync_dir(Path(folder))
        stage.rename(target)
        if os.name == "posix":
            sync_dir(target.parent)


def main():
    import argparse
    from .contract import registry
    from .verify import open_verified
    parser = argparse.ArgumentParser(description="Ripristino ACME prima dell'avvio di Caddy")
    parser.add_argument("backup", type=Path)
    parser.add_argument("identity", type=Path)
    parser.add_argument("generation")
    args = parser.parse_args()
    require(os.geteuid() == 0 and re.fullmatch("[a-z][a-z0-9-]{0,40}", args.generation), "ACME_TARGET")
    os.umask(0o077)
    with open_verified(args.backup, registry(), args.identity) as opened:
        inv = json.loads(opened["docker-inventory"].read_bytes())
        container, = [c for c in inv["containers"] if c["name"] == args.generation+"-caddy"]
        path = store(container)
        require(path is not None, "ACME_MOUNT")
        target = Path(path)
        info = target.parent.lstat()
        require(target.parent.resolve() == target.parent and info.st_uid == 0 and
                stat.S_IMODE(info.st_mode) == 0o700, "ACME_DIRECTORY")
        restore(opened["host-files"], inv["fileIndex"], path, target)


if __name__ == "__main__":
    main()
