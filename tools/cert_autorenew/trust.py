"""Aggiorna solo le ancore OUF, lasciando intatte le altre voci del PKCS12."""
import os
import json
from pathlib import Path
import stat

from . import runtime
from .adapters import atomic
from .authority import digest, TRUST, REMOVE, UNDO, DUAL, SINGLE, OLD, retained, bundle
from .ack import quorum
from .model import PROVE
from .identity import validate
from .runtime import require
from tools.site_profile.expiry import read


def transition(table, log, pin):
    from . import authority as ca, manager
    tx = log["items"]["ca"]
    require(tx["role"] == "ca" and tx["binding"] == ca.binding(table))
    phase = tx["phase"]
    if phase == manager.DONE:
        require(tx["result"] in ("RINNOVATO", "RITORNO"))
        side = "new" if tx["result"] == "RINNOVATO" else "old"
    elif phase in (ca.CREATE, ca.PRODUCE):
        if pin in tx.get("priorPins", []) + tx.get("expired", []):
            raise TimeoutError("Sostituzione dell’autorità in corso, ripetere la lettura")
        require(pin == ca.active_pin(log, table["inventory"])
                and pin in {tx[k] for k in ("old","dual","new") if k in tx})
        return
    elif phase in (ca.OLD, ca.DISCARD):
        side = "old"
    elif phase in (ca.DUAL, ca.DELIVER, ca.ACK, ca.HOLD, ca.PROVE, ca.RETURN, ca.BACK):
        side = "dual"
    elif phase in (ca.SINGLE, ca.FINISH):
        side = "new"
    elif phase in (ca.TRUST, ca.REMOVE, ca.UNDO, ca.model.REPLACE):
        raise TimeoutError("Ancore TLS in aggiornamento, ripetere la lettura")
    else:
        raise ValueError("Verificare la fase del rinnovo TLS")
    require(pin == ca.active_pin(log, table["inventory"]) == tx[side])


def store_entries(path):
    from stores import listed, PASSWORD
    from common import run, Held
    try:
        raw = run("KEYTOOL_TRUST", "/usr/bin/keytool", "-J-Duser.language=en", "-J-Duser.country=US",
                  "-list", "-rfc", "-keystore", path, "-storetype", "PKCS12",
                  "-storepass", PASSWORD, timeout=60).stdout
        return set(listed(raw).values())
    except Held as exc:
        if str(exc) == "KEYTOOL_TRUST_TIMEOUT":
            raise TimeoutError from exc
        raise ValueError("Verificare il truststore del sito") from exc


def verify_site(root, generation, table_pin, initial, log):
    """La CA A5 nasce con una sola ancora. Confrontare anche le voci extra del PKCS12."""
    from .issue import certs
    raw = read(root/"tls.json")
    require(digest(raw) == table_pin)
    table = json.loads(raw)
    inv = table["inventory"]
    require(inv["root"] == str(root) and inv["generation"] == generation and inv["caSha256"] == initial)
    bundle = read(root/"ca.pem")
    transition(table, log, digest(bundle))
    wanted = {certs.fingerprint(match.group()) for match in certs.PEM.finditer(bundle)}
    require(wanted and not certs.PEM.sub(b"", bundle).strip())
    require(store_entries(root/"truststore") == wanted)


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


def check_store(store, previous, successor, mode, extra):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from stores import reconcile
    require(reconcile(store, previous, successor, mode, extra) == read(store))


def snapshot(table, tx, successor, check_stores=None):
    leaves = {name for name, row in table["rows"].items() if row["adapter"] == "internal"}
    require(leaves == set(tx["leaves"]) == tx["completed"].keys())
    def verify():
        if check_stores:
            check_stores()
        for name in tx["leaves"]:
            row = table["rows"][name]
            actual = validate(dict(row, chain=str(successor)), *(Path(f["path"]) for f in row["files"]))
            require(actual == tx["completed"][name]["new"] == runtime.probe(table, name))
    quorum({name:lambda name=name:runtime.sample(table, name) for name in tx["leaves"]}, verify)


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
        def check_stores():
            require(digest(read(Path(inv["root"])/"ca.pem")) == tx["dual"])
            for store in {Path(inv["root"])/"truststore", *map(Path, inv["stores"].values())}:
                check_store(store, previous, successor, "dual", extra)
        snapshot(table, tx, successor, check_stores)
        return
    if mode in ("stage", "loaded"):
        staging = mode == "stage"
        require(role in tx["leaves"] and (tx["phase"] == DUAL if staging else tx["phase"] in (SINGLE, OLD)))
        side = "dual" if staging else "new" if tx["phase"] == SINGLE else "old"
        require(inv["caSha256"] == tx[side])
        if role in inv["stores"] or role in ("semantic", "ingestion"):
            store = Path(inv["stores"].get(role, Path(inv["root"])/"truststore"))
            check_store(store, previous, successor, side, extra)
        if staging and role == "postgres":
            return  # Server only, no client CA.
        runtime.loaded(table, role, trust_only=staging)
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
