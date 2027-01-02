"""A5 cold profile of capture v2. Both physical stores are inside host-files.

Unlike the logical survey, this needs a dedicated, stopped engine. Never
interpret a laboratory dump (possibly filtered) as a whole-machine backup.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import shutil
import stat
import subprocess
import tarfile

from platform_restart.profile import save, HEX, unique
from .apply import encrypt, publish, sync_dir, valid_cipher
from .contract import CHUNK, MIB, canonical, digest_file, read_json, registry, require, sha
from .host import Host

FAMILIES = {"docker-inventory": ["capture.docker"],
            "host-files": ["capture.postgres", "capture.iam", "capture.storage", "capture.etcd",
                           "capture.images", "capture.bind-sources", "capture.units", "capture.secrets"]}
TAR = ("/usr/bin/tar", "--numeric-owner", "--acls", "--xattrs", "--xattrs-include=*")


def pack(paths, sink, *, exclude=()):
    # GNU tar preserves sparse files, overlay whiteouts, hard links and capabilities.
    args = [*TAR, "--create", "--sparse", "--anchored", "--exclude=srv/*/runner.token",
            "--exclude=var/lib/docker/volumes/backingFsBlockDev",
            "--no-wildcards", *("--exclude="+str(p).lstrip("/") for p in exclude),
            "-C", "/", "--file=-", "--",
            *(str(p).lstrip("/") for p in paths)]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"LC_ALL":"C", "PATH":os.defpath}) as child:
        try:
            while block := child.stdout.read(CHUNK):
                sink.write(block)
            require(child.wait() == 0, "COLD_TAR")
        finally:
            if child.poll() is None:
                child.kill()


def inspect(path, paths, expected=None):
    roots = {PurePosixPath(p) for p in paths}
    require(roots and len(roots) == len(paths) and all(
        p.is_absolute() and len(p.parts) >= 3 and ".." not in p.parts
        and not roots.intersection(p.parents) for p in roots), "COLD_ROOT")
    seen = {}
    checks = dict(expected or {})
    source = {"fileobj":path} if hasattr(path, "read") else {"name":path}
    with tarfile.open(mode="r|", **source) as archive:
        for member in archive:
            p = PurePosixPath("/") / member.name
            require(member.name == str(p)[1:] and ".." not in p.parts and p not in seen
                    and (p in roots or seen.get(p.parent) == "dir"), "COLD_MEMBER")
            if member.name in checks:
                require(member.isfile(), "COLD_EXECUTABLE")
                with archive.extractfile(member) as content:
                    digest = hashlib.sha256()
                    while block := content.read(CHUNK):
                        digest.update(block)
                require(digest.hexdigest() == checks.pop(member.name), "COLD_EXECUTABLE")
            if member.islnk():
                link = PurePosixPath("/") / member.linkname
                require(member.linkname == str(link)[1:] and seen.get(link) == "file",
                        "COLD_HARDLINK")
            elif member.issym():
                require(p not in roots, "COLD_LINK")
            elif not member.isdir() and not member.isfile():
                require(member.ischr() and member.devmajor == member.devminor == 0 and
                        any(p.is_relative_to(r) for r in ("/var/lib/docker", "/var/lib/containerd")),
                        "COLD_DEVICE")
            seen[p] = "dir" if member.isdir() else "file" if member.isfile() else "link"
    require(roots <= seen.keys() and not checks, "COLD_MISSING")


class Stream:
    """One bounded age stream. Read through EOF even if tar stopped at its end marker."""
    def __init__(self, source, row, identity, age):
        self.source, self.row, self.identity, self.age = source, row, identity, age
        self.size = row["plainBytes"]

    @contextmanager
    def open(self):
        valid_cipher(self.source, self.row)
        with subprocess.Popen([str(self.age), "-d", "-i", str(self.identity), str(self.source)],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,
                              creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0) as child:
            self.pipe, self.count, self.digest = child.stdout, 0, hashlib.sha256()
            try:
                yield self
                while self.read(CHUNK):
                    pass
                require(child.wait() == 0, "DECRYPT_FAILED")
                require(self.count == self.size and self.digest.hexdigest() == self.row["plainSha256"],
                        "PLAIN_MISMATCH")
            finally:
                if child.poll() is None:
                    child.kill()

    def read(self, size):
        block = self.pipe.read(size)
        self.count += len(block)
        require(self.count <= self.size, "PLAIN_SIZE_MISMATCH")
        self.digest.update(block)
        return block


def extract(stream, stage):
    require(stage.is_dir() and not stage.is_symlink() and not any(stage.iterdir()), "COLD_STAGE")
    # Inspection already completed on the first pass. Do not publish even a
    # single directory until both age and tar have also completed this pass.
    with stream.open() as source, subprocess.Popen(
            [*TAR, "--extract", "--same-permissions", "--same-owner", "-C", stage, "--file=-"],
            stdin=subprocess.PIPE, stderr=subprocess.DEVNULL, env={"LC_ALL":"C","PATH":os.defpath}) as child:
        try:
            shutil.copyfileobj(source, child.stdin, CHUNK)
            child.stdin.close()
            require(child.wait() == 0, "COLD_EXTRACT")
        finally:
            if child.poll() is None:
                child.kill()
    os.sync()


def seal(folder, cfg, inventory, producer, *, defer_verification=False):
    folder.mkdir(mode=0o700)
    host = Host(cfg)
    run = secrets.token_hex(16)
    floor = cfg["minFreeMiB"] * MIB
    limit = shutil.disk_usage(folder).free - floor
    require(limit > 0, "CAPTURE_FREE_SPACE")
    origin = host.origin(run)
    doc = dict(schema="ouf.capture-manifest.v2", version="2", scope="completo", physical="a5",
               run=run, origin=origin, utc=datetime.now(timezone.utc).isoformat(),
               complete=False, sealed=True, excluded=[], families={}, archives={},
               registerSha256=sha(canonical(registry())), maxTotalBytes=limit, minFreeBytes=floor)
    if "revision" in inventory:
        doc["revision"] = inventory["revision"]
    if "rescue" in inventory:
        doc["rescue"] = inventory["rescue"]
    opening = secrets.token_hex(32)
    doc["openingSha256"] = sha(opening.encode())
    raw = canonical(dict(inventory, run=run, origin=origin, opening=opening))
    doc["planSha256"] = sha(raw)
    for name, write in (("docker-inventory", lambda out: out.write(raw)), ("host-files", producer)):
        row = dict(ids=FAMILIES[name], counts=dict(roots=len(inventory["paths"])))
        doc["families"][name] = row
        result = encrypt(host, cfg, folder/(name+".age"), write, limit, limit)
        if not defer_verification:
            valid_cipher(folder/(name+".age"), result)
        doc["archives"][name] = dict(row, **result)
        limit -= result["cipherBytes"]
    publish(folder/"manifest.json", doc)
    return digest_file(folder/"manifest.json")


def verify_archives(folder, pin):
    """Seconda lettura a sito riacceso, prima di pubblicare la cartella."""
    for name, row in manifest(folder, pin)["archives"].items():
        valid_cipher(folder/(name+".age"), row)


def manifest(folder, pin):
    path = folder/"manifest.json"
    require(not path.is_symlink() and digest_file(path) == pin, "MANIFEST_PIN")
    doc = read_json(path)
    require(doc["schema"] == "ouf.capture-manifest.v2" and doc["version"] == "2"
            and doc["scope"] == "completo" and doc.get("physical") == "a5" and doc["sealed"] is True
            and doc["registerSha256"] == sha(canonical(registry()))
            and HEX.fullmatch(doc["openingSha256"])
            and doc["complete"] is False and not doc["excluded"] and HEX.fullmatch(doc["origin"])
            and doc["archives"].keys() == doc["families"].keys() == FAMILIES.keys()
            and doc["planSha256"] == doc["archives"]["docker-inventory"]["plainSha256"],
            "COLD_MANIFEST")
    require({p.stem for p in folder.glob("*.age")} <= FAMILIES.keys(), "UNKNOWN_ARCHIVE")
    for name, row in doc["archives"].items():
        require(row["ids"] == FAMILIES[name] and doc["families"][name] == dict(
            ids=row["ids"], counts=row["counts"]) and all(
            HEX.fullmatch(row[k+"Sha256"]) and row[k+"Bytes"] > 0 for k in ("plain", "cipher")),
            "COLD_ARCHIVE")
    require(digest_file(path) == pin, "MANIFEST_PIN")
    return doc


def open_inventory(folder, doc, identity, age, *, off_host):
    if off_host and os.name == "posix" and Path("/etc/machine-id").exists():
        require(Host({}).origin(doc["run"]) != doc["origin"], "OFF_HOST_REQUIRED")
    inventory = Stream(folder/"docker-inventory.age", doc["archives"]["docker-inventory"], identity, age)
    require(inventory.size <= 16*MIB, "INVENTORY_SIZE")
    with inventory.open() as src:
        raw = b"".join(iter(lambda: src.read(CHUNK), b""))
    data = json.loads(raw, object_pairs_hook=unique)
    require(data["run"] == doc["run"] and data["origin"] == doc["origin"] and
            HEX.fullmatch(data["opening"]) and sha(data["opening"].encode()) == doc["openingSha256"] and
            data.get("revision") == doc.get("revision") and data.get("rescue") == doc.get("rescue") and
            all(row["counts"] == dict(roots=len(data["paths"])) for row in doc["archives"].values()),
            "COLD_INVENTORY")
    return data


@contextmanager
def opened(folder, pin, identity, age="age", *, work=None, off_host=False):
    doc = manifest(folder, pin)
    data = open_inventory(folder, doc, identity, age, off_host=off_host)
    archive = Stream(folder/"host-files.age", doc["archives"]["host-files"], identity, age)
    with archive.open() as src:
        inspect(src, data["paths"], data.get("executables"))
    yield data, archive


def begin(path, pin, targets, machine):
    binding = [pin, machine, list(map(str, targets))]
    if not os.path.lexists(path):
        require(not any(os.path.lexists(p) for p in targets), "SITE_EXISTS")
        save(path, dict(binding=binding, done=[], pending=None, moved={}, finished=False))
    require(path.is_file() and not path.is_symlink(), "RESTORE_JOURNAL")
    state = read_json(path)
    require(state["binding"] == binding and not state["finished"], "OTHER_OR_FINISHED_RESTORE")
    return Journal(path, state)


def identity(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), "RESTORE_TYPE")
    return [info.st_dev, info.st_ino]


class Journal:
    def __init__(self, path, state):
        self.path, self.state = path, state

    def step(self, key, action):
        if key in self.state["done"]:
            return
        require(self.state["pending"] in (None, key), "RESTORE_ORDER")
        self.state["pending"] = key
        save(self.path, self.state)
        action()
        self.state["done"].append(key)
        self.state["pending"] = None
        save(self.path, self.state)

    def move(self, source, dest):
        # Record the inode *before* publication. A power loss after rename
        # can only be reconciled with that inode, never by mere existence.
        key = str(dest)
        moved = self.state["moved"]
        if key not in moved:
            require(not os.path.lexists(dest), "SITE_EXISTS")
            moved[key] = identity(source)
            save(self.path, self.state)
        if os.path.lexists(source):
            require(identity(source) == moved[key] and not os.path.lexists(dest), "RESTORE_CONFLICT")
            if os.name == "posix":
                import ctypes
                libc = ctypes.CDLL(None, use_errno=True)
                require(libc.renameat2(-100, os.fsencode(source), -100, os.fsencode(dest), 1) == 0,
                        "RESTORE_NOREPLACE")
            else:
                source.rename(dest)
            sync_dir(dest.parent)
            sync_dir(source.parent)
        require(identity(dest) == moved[key], "RESTORE_CONFLICT")

    def finish(self):
        require(self.state["pending"] is None, "RESTORE_INCOMPLETE")
        self.state["finished"] = True
        save(self.path, self.state)
