"""Aggiorna solo le ancore OUF, lasciando intatte le altre voci del PKCS12."""
import os
from pathlib import Path
import stat

from . import runtime
from .adapters import atomic
from .authority import digest, TRUST, REMOVE, UNDO, DUAL, SINGLE, OLD, retained, bundle
from .ack import confirm, NegativeAck, quorum, observation
from .model import PROVE
from .identity import fingerprint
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


def update_store(store, previous, successor, mode, extra):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from stores import reconcile
    replace(store, reconcile(store, previous, successor, mode, extra))


def deploy(table, folder, tx, job):
    inv, rows = table["inventory"], table["rows"]
    role, mode = job["role"], job["mode"]
    previous, successor = folder/"previous.pem", folder/"successor.pem"
    anchors = dict(old=read(previous), new=read(successor))
    extra = retained(folder, tx)
    anchors["dual"] = bundle(folder, tx)
    require(all(digest(raw) == tx[k] for k, raw in anchors.items()))
    if mode == "quorum":
        require(role == "root" and tx["phase"] == PROVE and inv["caSha256"] == tx["dual"])
        signer = fingerprint(successor)
        pins = [fingerprint(previous), signer, *map(fingerprint, extra)]
        quorum("ca", {name: observation(tx["completed"][name]["new"], signer, pins)
                      for name in tx["leaves"]})
        return
    if mode in ("stage", "loaded"):
        require(role in tx["leaves"] and (tx["phase"] == DUAL if mode == "stage" else tx["phase"] in (SINGLE, OLD)))
        old, new = fingerprint(previous), fingerprint(successor)
        leaf = fingerprint(Path(rows[role]["certificate"]))
        def check():
            staging = mode == "stage"
            issuer = new if tx["phase"] == SINGLE or leaf == tx["completed"][role].get("new") else old
            confirm(role, "ca", leaf, issuer, [old, new, *map(fingerprint, extra)] if staging else [issuer],
                    staging=staging)
        try:
            check()
        except NegativeAck:
            service = "onboarding" if role == "authorization" else role
            cid = runtime.inspect(table, service)[0]
            app = inv["docker"][service]
            if "command" in app:
                runtime.restart_module(inv, app, cid)
            else:
                runtime.docker(inv, "restart", "--time", "40", cid)
            check()
        return
    require(role in tx["services"] and mode == {TRUST:"dual", REMOVE:"new", UNDO:"old"}[tx["phase"]])
    root = Path(inv["root"])
    if role == "root":
        path = root/"ca.pem"
        require(read(path) in anchors.values() or digest(read(path)) in tx.get("priorPins", []) + tx.get("expired", []))
        update_store(root/"truststore", previous, successor, mode, extra)
        replace(path, anchors[mode])
        return
    row = rows[role]
    path = Path(row["certificate"]).parent/"ca.pem"
    require(read(path) in anchors.values() or digest(read(path)) in tx.get("priorPins", []) + tx.get("expired", []))
    store = inv["stores"].get(role)
    if store:
        update_store(Path(store), previous, successor, mode, extra)
    replace(path, anchors[mode])
    if role in ("gateway", "public"):
        runtime.update_apisix(row, role)
