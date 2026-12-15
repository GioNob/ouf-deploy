"""Check configured data paths against the predecessor's observed Linux mounts."""

from pathlib import PurePosixPath

from .contract import matches, require


def absolute_path(value):
    require(isinstance(value, str) and value.startswith("/") and not value.startswith("//")
            and "\0" not in value and ".." not in value.split("/"), "PERSISTENT_PATH_INVALID")
    return PurePosixPath(value)


def check_persistent_paths(profile, old):
    if "persistentPathEnv" not in profile:
        return
    names = profile["persistentPathEnv"]
    require(isinstance(names, list) and names and all(matches(r"[A-Za-z_][A-Za-z0-9_]*", n) for n in names)
            and len(names) == len(set(names)), "PERSISTENT_PATH_PROFILE_REQUIRED")
    mounts = old.get("Mounts") or []
    # Engine can represent --tmpfs in HostConfig.Tmpfs alone. It can shadow a parent bind.
    targets = {absolute_path(m["Destination"]): m for m in mounts}
    for dest in old["HostConfig"].get("Tmpfs") or {}:
        targets[absolute_path(dest)] = {"Type": "tmpfs"}
    require(targets, "PERSISTENT_MOUNTS_REQUIRED")
    env = old["Config"].get("Env") or []
    for name in names:
        values = [entry.split("=", 1)[1] for entry in env if entry.startswith(name + "=")]
        require(len(values) == 1, "PERSISTENT_PATH_ENV_REQUIRED")
        data = absolute_path(values[0])
        mount = next((targets[p] for p in (data, *data.parents) if p in targets), None)
        require(mount is not None, "PERSISTENT_PATH_UNCOVERED")
        require(mount["Type"] == "bind", "EXPLICIT_BIND_MOUNTS_REQUIRED")
        require(mount.get("RW") is True, "PERSISTENT_BIND_RW_REQUIRED")
        # A path below the bind can resolve, inside the container, through a symlink to volatile
        # storage that the inspect cannot see (review 61d-b, Astra). The data path must therefore be
        # the bind destination itself: a mount point is never a symlink in the container namespace.
        require(data in targets and targets[data] is mount, "PERSISTENT_PATH_NOT_BIND_ROOT")


import os
from pathlib import Path
import stat

from . import public_output
from .frame_spec import directory_facts, disjoint


def directories(p):
    if "configDelta" in p:
        return p["configDelta"].get("directories", ())
    proof = p.get("csvV2")
    return proof.get("retained", ()) if isinstance(proof, dict) else ()


def access(row, uid, gid):
    require(uid > 0 and (uid == row["uid"] or row["mode"] == "dirRo"
            and gid == row["gid"] and row["permissions"] == "0750"), "DIRECTORY_ACCESS_DENIED")


def durable(row, probe):
    # A bind alone does not distinguish a durable host volume from tmpfs.
    source = absolute_path(row["source"])
    backing = {}
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        mount = PurePosixPath(fields[4])
        require(source not in mount.parents, "DIRECTORY_NESTED_MOUNT")
        if mount == source or mount in source.parents:
            backing[mount] = fields
    fields = backing[next(k for k in (source, *source.parents) if k in backing)]
    require(fields[fields.index("-") + 1] in ("ext4", "xfs", "btrfs")
            and "rw" in fields[5].split(","), "DIRECTORY_NOT_PERSISTENT")
    require("system.posix_acl_access" not in os.listxattr(source), "DIRECTORY_ACCESS_UNPROVEN")
    if probe and row["mode"] == "rw":
        # Like Java FileChannel.tryLock, use a POSIX record lock. O_TMPFILE
        # never publishes a name, even on failure. Never touch journal locks.
        import fcntl
        fd = os.open(source, os.O_TMPFILE | os.O_RDWR, 0o600)
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(os.write(fd, b"1") == 1, "DIRECTORY_WRITE_FAILED")
            os.fsync(fd)
        finally:
            os.close(fd)


def mount_roots():
    # /proc/self/mountinfo supplies both the namespace mount point and its
    # root on the backing filesystem. A bind can hide every visible parent.
    import re

    def decode(value):
        return PurePosixPath(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value))

    roots = {}
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        _, _, device, root, target, *_ = line.split()
        roots[decode(target)] = (device, decode(root))
    return roots


def backing_path(source, roots):
    mount = next(p for p in (source, *source.parents) if p in roots)
    device, root = roots[mount]
    return device, root / source.relative_to(mount)


def physically_disjoint(left, right, roots):
    # Bind mounts can expose an ancestor under another name. Comparing just
    # the leaves misses this, comparing all pairs would reject siblings.
    if not disjoint(left, [right]):
        return False
    dev_a, a = backing_path(left, roots)
    dev_b, b = backing_path(right, roots)
    return ((dev_a != dev_b or disjoint(a, [b]))
            and not any(os.path.samefile(left, p) for p in (right, *right.parents))
            and not any(os.path.samefile(right, p) for p in left.parents))


def mount_sources(doc, roots, *, peer_runtime=None):
    """Expand recursive binds using namespace paths, before comparing backing paths."""
    host = doc.get("HostConfig")
    for mount in doc["Mounts"]:
        if mount["Type"] == "tmpfs":
            continue
        target = mount.get("Destination")
        source = absolute_path(mount["Source"])
        readonly_peer = peer_runtime is not None and mount.get("RW") is False
        if not readonly_peer:
            yield target, source
        if mount["Type"] != "bind":
            continue
        children = [point for point in roots if source in point.parents]
        if not children:
            continue
        # The Engine list response omits HostConfig.Mounts. Only a matching
        # inspect spec can prove that a submount wasn't included.
        if host is None and peer_runtime is not None and target is not None:
            inspected = peer_runtime.inspect(doc["Id"])
            require(inspected["Id"] == doc["Id"], "DIRECTORY_PROOF_UNAVAILABLE")
            host = inspected["HostConfig"]
        specs = [s for s in ((host or {}).get("Mounts") or ())
                 if s.get("Target") == target and s.get("Source") == mount["Source"] and s.get("Type") == "bind"]
        require(len(specs) <= 1, "DIRECTORY_PROOF_UNAVAILABLE")
        options = (specs[0].get("BindOptions") or {}) if specs else {}
        if options.get("NonRecursive") is True:
            continue
        # A read-only parent alone does not guarantee read-only submounts.
        if readonly_peer and options.get("ReadOnlyForceRecursive") is True:
            continue
        for child in children:
            yield target, child


def exclusive(rt, rows, current, roots=None):
    # The executor serializes starts under the installation flock. Include
    # restarting and paused peers in the independent Engine census.
    for peer in rt.api("GET", "/containers/json?all=1"):
        if peer["Id"] == current or peer["State"] in ("created", "exited", "dead"):
            continue
        if roots is None:
            roots = mount_roots()
        for _, other in mount_sources(peer, roots, peer_runtime=rt):
            for row in rows:
                source = absolute_path(row["source"])
                require(physically_disjoint(source, other, roots),
                        "DIRECTORY_WRITER_CONFLICT")


def mounted(doc, row, facts, uid, gid):
    pid = doc["State"]["Pid"]
    require(doc["State"]["Running"] and pid > 0, "DIRECTORY_PROCESS_UNPROVEN")
    proc = Path("/proc", str(pid))
    status = {line.split(":")[0]: line.split()[-1] for line in (proc / "status").read_text().splitlines()
              if line.startswith(("Uid:", "Gid:"))}
    require((int(status["Uid"]), int(status["Gid"])) == (uid, gid), "DIRECTORY_PROCESS_CHANGED")
    fd = os.open(proc / "root", os.O_DIRECTORY | os.O_RDONLY)
    try:
        for part in absolute_path(row["target"]).parts[1:]:
            parent = os.fstat(fd)
            shift = 6 if uid == parent.st_uid else 3 if gid == parent.st_gid else 0
            require(parent.st_mode & (1 << shift), "DIRECTORY_TRAVERSAL_DENIED")
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if row["mode"] == "dirRo":
            renewable_files(doc, row, fd, uid, gid)
        require(stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino) == (facts["dev"], facts["ino"])
                and bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY) == (row["mode"] == "dirRo"),
                "DIRECTORY_MOUNT_CHANGED")
    finally:
        os.close(fd)


def verify_directories(p, rt, doc, *, plan=None, before_start=False, predecessor=False):
    rows = directories(p)
    if not rows:
        return {}
    targets = {m["Destination"] for m in doc["Mounts"]}
    inherited = [r for r in rows if r["target"] in targets]
    if predecessor and plan is not None and not inherited:
        return {}  # Returning to a frame without these mounts needs no new material.
    user = doc["Config"].get("User")
    require(matches(r"[1-9][0-9]*:[0-9]+", user), "DIRECTORY_NUMERIC_USER_REQUIRED")
    uid, gid = map(int, user.split(":"))
    pins = {}
    try:
        selected = inherited if predecessor and plan is not None else rows
        roots = mount_roots()
        exclusive(rt, selected, None if before_start else doc["Id"], roots)
        mounts = list(mount_sources(doc, roots))
        seen = set()
        sources = []
        for row in selected:
            source = absolute_path(row["source"])
            require(all(physically_disjoint(source, other, roots) for other in sources), "DIRECTORY_SOURCE_OVERLAP")
            sources.append(source)
            access(row, uid, gid)
            facts = directory_facts(row, p)
            identity = (facts["dev"], facts["ino"])
            require(identity not in seen, "DIRECTORY_SOURCE_OVERLAP")
            seen.add(identity)
            durable(row, before_start)
            for target, other in mounts:
                if target != row["target"]:
                    require(physically_disjoint(source, other, roots),
                            "DIRECTORY_SOURCE_OVERLAP")
            if not before_start and row in inherited:
                mounted(doc, row, facts, uid, gid)
            key = public_output.fingerprint("directory", row)
            pins[key] = public_output.fingerprint(key, facts)
            if plan is not None:
                require(plan["directoryPins"].get(key) == pins[key], "DIRECTORY_IDENTITY_CHANGED")
    except (OSError, StopIteration, KeyError, ValueError, AttributeError, IndexError, TypeError):
        require(False, "DIRECTORY_PROOF_UNAVAILABLE")
    return pins


def renewable_files(doc, row, fd, uid, gid):
    """Check current direct references by metadata only. Never pin token contents."""
    root = PurePosixPath(row["target"])
    for item in doc["Config"].get("Env") or ():
        key, _, value = item.partition("=")
        if not key.endswith("_FILE") or PurePosixPath(value).parent != root:
            continue
        info = os.stat(PurePosixPath(value).name, dir_fd=fd, follow_symlinks=False)
        shift = 6 if uid == info.st_uid else 3 if gid == info.st_gid else 0
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size > 0
                and info.st_uid in (0, row["uid"]) and not info.st_mode & 0o022
                and info.st_mode & (4 << shift), "DIRECTORY_FILE_UNREADABLE")
