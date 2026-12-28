"""Aggiorna solo le ancore OUF, lasciando intatte le altre voci del PKCS12."""
import os
from pathlib import Path
import stat

from . import runtime
from .adapters import atomic
from .authority import digest, TRUST, REMOVE, UNDO, REPAIR, HOLD, FINISH
from .runtime import require
from tools.site_profile.expiry import read


def replace(path, raw):
    info = path.lstat()
    require(path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and (info.st_uid == 0 or info.st_uid == info.st_gid))
    if path.read_bytes() == raw:
        return
    atomic(path, raw, info.st_uid if info.st_uid else None,
           gid=info.st_gid if not info.st_uid else None, mode=stat.S_IMODE(info.st_mode))


def update_store(store, previous, successor, mode):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from stores import reconcile
    replace(store, reconcile(store, previous, successor, mode))


def deploy(table, folder, tx, job):
    inv, rows = table["inventory"], table["rows"]
    role, mode = job["role"], job["mode"]
    if mode == "application":
        require(tx["phase"] in (HOLD, FINISH) and role == "semantic")
        require(runtime.probe(table, role, application=True)
                == runtime.fingerprint(Path(rows[role]["certificate"])))
        return
    expected = {TRUST:"dual", REPAIR:"dual", REMOVE:"new", UNDO:"old"}[tx["phase"]]
    require(mode == tx.get("recover", expected)
            and role == tx["services"][tx["cursor"]])
    previous, successor = folder/"previous.pem", folder/"successor.pem"
    anchors = dict(old=read(previous), new=read(successor))
    anchors["dual"] = anchors["old"].rstrip()+b"\n"+anchors["new"]
    require(all(digest(raw) == tx[k] for k, raw in anchors.items()))
    inv["caPins"] = [tx["dual"], tx["new" if tx["phase"] in (REMOVE, REPAIR) else "old"]]
    root = Path(inv["root"])
    if role == "root":
        for service in tx["services"][1:]:
            runtime.inspect(table, service)
        path = root/"ca.pem"
        require(read(path) in anchors.values())
        update_store(root/"truststore", previous, successor, mode)
        replace(path, anchors[mode])
        return
    row, app = rows[role], inv["docker"][role]
    cid, pid, _, binds = runtime.inspect(table, role)
    path = Path(row["certificate"]).parent/"ca.pem"
    require(read(path) in anchors.values())
    store = inv["stores"].get(role)
    if store:
        update_store(Path(store), previous, successor, mode)
    replace(path, anchors[mode])
    if role in ("gateway", "public"):
        runtime.update_apisix(row, role)
    stale = any(not os.path.samefile(Path(f"/proc/{pid}/root")/target.lstrip("/"), source)
                for target, source in binds.items() if source in (str(root/"ca.pem"), str(root/"truststore")))
    # The Go batch client and listener rebuild TLS from their directory. The
    # default SSL_CERT_FILE is a separate file bind. JVM and NGINX cache trust.
    if stale or role not in ("mcp", "iam"):
        if "command" in app:
            runtime.restart_module(inv, app, cid)
        else:
            runtime.docker(inv, "restart", "--time", "40", cid)
    runtime.ready(table, role)
    observed, pid, _, binds = runtime.inspect(table, role)
    require(observed == cid)
    for target, source in binds.items():
        if source in (str(root/"ca.pem"), str(root/"truststore")):
            require(os.path.samefile(Path(f"/proc/{pid}/root")/target.lstrip("/"), source))
    if store:
        require(os.path.samefile(Path(f"/proc/{pid}/root/storage")/Path(store).name, store))
    require(read(path) == anchors[mode] and
            os.path.samefile(Path(f"/proc/{pid}/root")/app["mount"].lstrip("/")/"ca.pem", path))
