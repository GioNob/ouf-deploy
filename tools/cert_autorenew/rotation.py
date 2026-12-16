import os
import stat
from pathlib import Path
from tempfile import TemporaryDirectory

from certs import check_key, dates, fingerprint, prepare_pair, verify
from common import canonical, file, need, regular, sync_dir
from probes import accept
import site_profile as site
from site_profile import inspect, mounted
from stores import build


def target_mode(name):
    return 0o400 if name.endswith(".p12") else 0o600


def frame(path, uid, mode):
    info = regular(canonical(path))
    need(info.st_uid == info.st_gid == uid and stat.S_IMODE(info.st_mode) == mode,
         "FILE_OWNER_OR_MODE")
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]


def opaque(state):
    return {tuple(info[:2]) for group in ("old", "new") for info in state[group].values()}


def metadata(leaf, leaf_end, ca_end):
    return dict(leafSha256=leaf, leafNotAfter=leaf_end.isoformat(), caNotAfter=ca_end.isoformat())


def preflight(ctx, observed, clients, expired=False):
    ctx.phase = "preflight"
    old = {name: frame(path, uid, target_mode(name)) for name, (path, uid) in site.TARGETS.items()}
    filesystem = site.WORK.stat().st_dev
    for name, (path, _) in site.TARGETS.items():
        need(old[name][0] == path.parent.stat().st_dev == filesystem, "CROSS_FILESYSTEM")
    leaf, ca, key, issuer = (site.TARGETS[name][0] for name in
                             ("server.pem", "ca.pem", "server.key", "issuer.key"))
    pid, _, _ = inspect(site.SERVER)
    base = site.SERVER["destination"] + "/" + site.SERVER["tlsDir"]
    for path in (leaf, ca, key):
        mounted(pid, base + "/" + path.name, path)
    need(fingerprint(leaf.read_bytes()) == observed[0], "SERVED_LEAF_DISK_DRIFT")
    verify(ca, leaf, expired)
    check_key(ca, issuer)
    check_key(leaf, key)
    state = {"old": old, "new": {}, "previous": metadata(*observed)}
    # No client can pass a probe against an expired certificate: only its replacement can.
    state["clients"] = [row["label"] for row in clients if expired or
                        accept(ctx, [row], ca, observed[0], opaque(state), use_jvm=True)]
    return state


def prepare(ctx, window, state, renew_ca):
    ctx.phase = "prepare"
    prepare_pair(window, renew_ca)
    if renew_ca:
        for row in site.CLIENTS:
            count = build(window, row, site.TARGETS["ca.pem"][0])
            ctx.event("truststore", client=row["label"], trustedEntries=count)
    for name, (_, uid) in site.TARGETS.items():
        if not renew_ca and name not in ("server.key", "server.pem"):
            continue
        path = file(window / name)
        os.chown(path, uid, uid)
        path.chmod(target_mode(name))
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
        state["new"][name] = frame(path, uid, target_mode(name))
    ca, leaf = (window / name for name in ("ca.pem", "server.pem"))
    # In a leaf-only rotation the CA copy is used by the post-change probes.
    with ca.open("rb") as stream:
        os.fsync(stream.fileno())
    state["next"] = metadata(fingerprint(leaf.read_bytes()), dates(leaf.read_bytes())[1],
                             dates(ca.read_bytes())[1])
    sync_dir(window)


def backups(window, state):
    for name, (path, uid) in site.TARGETS.items():
        mode = target_mode(name)
        need(frame(path, uid, mode) == state["old"][name], "LIVE_FILE_DRIFT")
        if name in state["new"]:
            need(frame(window / name, uid, mode) == state["new"][name], "PREPARED_FILE_DRIFT")
    backup = window / "backup"
    backup.mkdir(mode=0o700)
    for name, (path, uid) in site.TARGETS.items():
        os.link(path, backup / name, follow_symlinks=False)
        need(frame(backup / name, uid, target_mode(name)) == state["old"][name], "BACKUP_FILE_DRIFT")
    sync_dir(backup)
    sync_dir(window)
    sync_dir(window.parent)
    return backup


def replace(source, target, scratch):
    canonical(target.parent)
    if os.path.samestat(source.stat(), target.lstat()):
        return
    with TemporaryDirectory(prefix="rename-", dir=scratch) as name:
        link = Path(name) / "next"
        os.link(source, link, follow_symlinks=False)
        os.replace(link, target)
    sync_dir(target.parent)
