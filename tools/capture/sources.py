"""Additional sources of durable state for the v2 census."""
import base64
from contextlib import closing
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import subprocess
import tarfile
import time

from .contract import Held, MIB, canonical, digest_file, require, sha
from . import live

BASES = ("/etc", "/var/lib", "/var/log", "/opt", "/srv", "/usr/local/bin", "/usr/local/sbin",
         "/usr/local/lib", "/usr/local/libexec")
IAM_PATH = "/opt/keycloak/data"


def discover(services, output, bases=BASES):
    """Bound owner search to installation locations, never walk / or collect all root-owned files."""
    owners, paths = set(), set()
    for unit, values in services.items():
        if not isinstance(values, dict):
            continue
        for key in ("FragmentPath", "DropInPaths", "EnvironmentFiles", "WorkingDirectory",
                    "ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload", "Environment"):
            for name in re.findall(r"""(?:^|[\s='"])(/[^\s;'"{}]+)""", values.get(key, "")):
                path = Path(name)
                if (path.is_absolute() and ".." not in path.parts and len(path.parts) > 2 and
                        path.parts[1] not in ("proc", "dev", "sys") and
                        (path.is_file() or path.is_dir() or path.is_symlink())):
                    paths.add(path)
        for key, base in (("StateDirectory", "/var/lib"), ("LogsDirectory", "/var/log"),
                          ("ConfigurationDirectory", "/etc")):
            for name in values.get(key, "").split():
                paths.add(Path(base) / name.split(":")[0])
        if unit.startswith("ouf-") and values.get("User") and os.name == "posix":
            import pwd
            user = values["User"]
            try:
                owners.add(int(user) if user.isdecimal() else pwd.getpwnam(user).pw_uid)
            except KeyError:
                pass  # Historical unit, no longer a local account.
    candidates = [p for base in map(Path, bases) if base.is_dir() for p in base.iterdir()]
    for path in candidates:
        if path.name.startswith("ouf"):
            paths.add(path)
            owners.add(path.lstat().st_uid)
    owners.discard(0)
    if owners:
        paths.update(p for p in candidates if p.lstat().st_uid in owners)
    # The private capture spool is an output, never a source.
    spool = Path(output).parent
    if spool in paths:
        paths.remove(spool)
        for item in spool.iterdir():
            if item != Path(output) and not re.fullmatch(r"\.capture-decision-[0-9a-f]{64}", item.name):
                paths.add(item)
    return sorted(str(p) for p in paths)


def sqlite_backup(path):
    deadline = time.monotonic() + 30

    def progress(*_):
        require(time.monotonic() < deadline, "SQLITE_BACKUP_BUSY")

    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as source, \
                closing(sqlite3.connect(":memory:")) as target:
            source.backup(target, pages=256, progress=progress)
            require(target.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLITE_INTEGRITY")
            return target.serialize()
    except sqlite3.Error:
        raise Held("SQLITE_BACKUP_FAILED") from None


def sqlite_main(path):
    with path.open("rb") as stream:
        return stream.read(16) == b"SQLite format 3\x00"


def iam_binding(inv, site):
    mounts = [(c, Path(src)) for c in inv["containers"] for kind, src, dst, _ in c["mounts"]
              if kind == "bind" and dst == IAM_PATH]
    binding = site.get("keycloak", {})
    if binding.get("mode") != "iam-data":
        require(not mounts, "IAM_DATA_UNCLASSIFIED")
        return
    require(len(mounts) == 1, "IAM_DATA_BIND_REQUIRED")
    container, root = mounts[0]
    require(container["name"] == binding["container"] and
            inv["parameters"][container["name"]]["State"] == "exited", "IAM_STOP_REQUIRED")
    require(root.is_absolute() and "," not in str(root) and root.resolve(strict=True) == root,
            "IAM_DATA_PATH")
    h2 = root / "h2"
    require(h2.is_dir() and not h2.is_symlink(), "IAM_H2_REQUIRED")
    # A lock, temporary or second store means an open or interrupted database. The trace is only a log.
    names = [f.name for f in h2.iterdir() if not f.name.endswith(".trace.db")]
    others = sorted({"." + n.partition(".")[2] for n in names if not n.endswith(".mv.db")})
    require(not others and len(names) == 1, f"IAM_H2_NOT_QUIESCENT {len(names)} {' '.join(others)}".rstrip())
    db = h2 / names[0]
    require(db.is_file() and not db.is_symlink() and db.stat().st_nlink == 1, "IAM_H2_FILE")
    return dict(mode="iam-data", path=str(db), image=container["image"],
                bytes=db.stat().st_size, sha256=digest_file(db))


def export_iam(host, binding):
    """Never start a second Keycloak on the original H2 file or publish its raw bytes."""
    db = Path(binding["path"])
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", binding["image"]), "IAM_IMAGE_ID")
    raw = host.read("run", "--rm", "--pull=never", "--network=none", "--log-driver=none",
                    "--mount", "type=bind,readonly,src=" + str(db.parent) + ",dst=/source",
                    "--tmpfs", IAM_PATH + ":rw,mode=1777", "--tmpfs", "/tmp:rw,mode=1777",
                    "--entrypoint", "/bin/sh", binding["image"], "-ec",
                    'mkdir /opt/keycloak/data/h2; cp /source/*.mv.db /opt/keycloak/data/h2/; '
                    '/opt/keycloak/bin/kc.sh export --file /tmp/realm.json --users realm_file >&2; '
                    'cat /tmp/realm.json')
    require(digest_file(db) == binding["sha256"], "IAM_DATA_CHANGED")
    rows = live.load(raw)
    require(isinstance(rows, list) and rows, "IAM_EXPORT_EMPTY")
    realms = {r["realm"]: live.realm_export(r) for r in rows}
    require(len(realms) == len(rows) and all(r.get("clients") and isinstance(r.get("users", []), list)
                                            for r in rows), "IAM_EXPORT_INCOMPLETE")
    require(not live.PEM.search(canonical(realms)), "D072_IAM_EXPORT")
    return realms


def layer(host, container, limit, classify, issue):
    """docker export omits mounts. Retain only filesystem differences, never the base layers."""
    name, cid = container["name"], container["cid"]
    if "rwBytes" not in container:
        return
    size = container.pop("rwBytes")
    cls, _ = classify("layer", name, size)
    if cls not in ("prova", "dati", "configurazione"):
        return
    changes = {}
    for line in host.read("diff", cid).splitlines():
        op, path = line.split(" ", 1)
        p = PurePosixPath(path)
        require(op in ("A", "C", "D") and p.is_absolute() and ".." not in p.parts, "LAYER_PATH")
        if not any(p.is_relative_to(m[2]) for m in container["mounts"]):
            changes[str(p)] = {"op": op}
    pending = {p for p, change in changes.items() if change["op"] != "D"}
    if pending:
        with host.process("docker", ["export", cid], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as proc:
            try:
                with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
                    for m in archive:
                        path = "/" + str(PurePosixPath(m.name)).lstrip("/")
                        if path not in pending:
                            continue
                        pending.remove(path)
                        row = changes[path]
                        row.update(mode=m.mode, uid=m.uid, gid=m.gid, mtime=m.mtime)
                        if m.isdir():
                            row["directory"] = True
                        elif m.issym():
                            row["link"] = m.linkname
                        elif m.isfile():
                            limit -= m.size
                            require(limit >= 0, "LAYER_LIMIT")
                            raw = archive.extractfile(m).read()
                            from .survey import RAW_KEY, KEY
                            if (live.PEM.search(raw) or RAW_KEY.search(raw) or
                                    path.lower().endswith((".key", ".p12", ".pfx", ".jks")) or
                                    KEY.search(path) and PurePosixPath(path).suffix in ("", ".der")):
                                issue(name + path, "D072 chiave nel livello", "Rigenerare in sede", False)
                                row["excluded"] = "D072"
                            else:
                                require(not raw.startswith(b"SQLite format 3\x00"), "MOUNT_SQLITE_REQUIRED")
                                row.update(content=base64.b64encode(raw).decode(), sha256=sha(raw))
                        else:
                            raise Held("LAYER_SPECIAL_FILE")
                while proc.stdout.read(MIB):
                    pass
                require(proc.wait() == 0 and not pending, "LAYER_CHANGED")
            finally:
                if proc.poll() is None:
                    proc.kill()
    return changes
