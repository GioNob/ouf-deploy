"""Passaggio di autorità nel giornale del gestore. Nessuna chiave CA in questo processo."""
import hashlib
import json
import os
from pathlib import Path

from . import adapters, common, settings
from .identity import validate
from tools.site_profile import expiry

CREATE, TRUST, SWITCH = "creazione", "doppia fiducia", "cambio firma"
ISSUE, HOLD, REMOVE = "riemissione", "sovrapposizione", "ritiro"
FINISH, REVERT, UNDO = "distruzione", "ripristino certificati", "ripristino fiducia"
REPAIR, ACTIVATE = "ripristino doppia fiducia", "attivazione"
DAY = 86400


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def binding(table):
    return digest(json.dumps(table, sort_keys=True).encode())


def active_pin(log, inventory):
    return log.get("caSha256", inventory.get("caSha256"))


def custody(folder, tx, action):
    job = {key: tx[key] for key in ("attempt", "old", "new", "days") if key in tx}
    adapters.save(folder/"custody.job", dict(job, action=action))
    adapters.run("systemctl", "start", "ouf-autorita.service")


def trust(folder, role, mode):
    adapters.save(folder/"trust.job", dict(role=role, mode=mode))
    adapters.run("systemctl", "start", "ouf-fiducia.service", timeout=600)


def proof(folder, table, role, pin, ca=None):
    row = table["rows"][role]
    paths = [Path(f["path"]) for f in row["files"]]
    if ca:
        row = dict(row, chain=str(ca))
    actual = validate(row, *paths)
    adapter = adapters.Internal(folder, role, table["rows"][role],
                                dict(table["inventory"], caSha256=pin), dict(attempt="", new=actual, initial=True))
    adapter.verify()
    return actual


def deadline(start, days, latest):
    return max(start + days*DAY, latest + 1)


def begin(table, folder, log, config, now, force):
    inv, rows = table["inventory"], table["rows"]
    pin = active_pin(log, inv)
    ca = Path(inv["root"])/"ca.pem"
    end, = expiry.dates(ca, file_pin=pin)
    cfg = config["ca"]
    if not force and end-now > cfg["advance"]*DAY:
        return None
    if not settings.allowed(now, cfg):
        return {"due": True}
    # Refresh the MCP file bind before probing IAM and the public gateway from MCP.
    leaves = sorted((k for k, r in rows.items() if r["adapter"] == "internal"),
                    key=lambda role: (role != "mcp", role))
    if not leaves:
        raise ValueError("Nessuna identità interna")
    latest = max(next(expiry.dates(Path(rows[k]["certificate"]))) for k in leaves)
    if deadline(now, cfg["overlapDays"], latest) >= now + (cfg["days"]-cfg["advance"])*DAY:
        return {"due": True}
    adapters.atomic(folder/"previous.pem", expiry.read(ca))
    return dict(phase=CREATE, role="ca", days=cfg["days"], advance=cfg["advance"], old=pin,
                overlapDays=cfg["overlapDays"], binding=binding(table), attempt=os.urandom(32).hex(),
                leaves=leaves, services=["root", *[k for k in leaves if k not in ("authorization", "postgres")]],
                completed={}, cursor=0, latest=latest, oldEnd=end)


def advance(table, folder, log, config, checkpoint, now, returning=False):
    from . import manager as m
    items, rows = log["items"], table["rows"]
    tx = items["ca"]
    if tx["binding"] != binding(table):
        raise ValueError("Inventario cambiato durante il passaggio")
    if tx["phase"] == m.WAIT:
        if now < tx["retry"] and not returning:
            return
        tx["phase"] = tx.pop("resume")
        tx.pop("retry")
        checkpoint()
    if returning:
        if tx["phase"] in (REMOVE, REPAIR, FINISH) or tx.get("child"):
            raise ValueError("Ritorno non disponibile durante questo passo")
        if tx["phase"] == CREATE:
            raise ValueError("Nessun cambio da annullare")
        inv = dict(table["inventory"], caSha256=active_pin(log, table["inventory"]))
        for role, child in tx["completed"].items():
            if not adapters.Internal(folder, role, rows[role], inv, child).valid_old():
                raise ValueError("Predecessore non ripristinabile")
        tx.pop("recover", None)
        tx.update(phase=REVERT, cursor=0)
        checkpoint()
    if tx["phase"] == REMOVE:
        # The root bind may already have changed, even at cursor zero. Reinstall
        # dual trust before probing clients which still hold the previous inode.
        tx.pop("recover", None)
        tx.update(phase=REPAIR, cursor=0)
        checkpoint()
    retry = config["ca"]["retryMinutes"]
    old, new = folder/"previous.pem", folder/"successor.pem"
    services = tx["services"]
    while tx["phase"] != m.DONE:
        phase = tx["phase"]
        pin = active_pin(log, table["inventory"])
        inv = dict(table["inventory"], caSha256=pin)
        try:
            if digest(expiry.read(old)) != tx["old"]:
                raise ValueError
            if phase != CREATE and digest(expiry.read(new)) != tx["new"]:
                raise ValueError
            if phase == CREATE:
                custody(folder, tx, "create")
                successor = digest(expiry.read(new))
                end, = expiry.dates(new)
                if successor == pin:
                    raise ValueError
                dual = expiry.read(old).rstrip()+b"\n"+expiry.read(new)
                until = deadline(now, tx["overlapDays"], tx["latest"])
                if until + tx["advance"]*DAY >= end:
                    custody(folder, dict(tx, new=successor), "revert")
                    tx.update(phase=m.DONE, result="RITORNO", due=True)
                else:
                    tx.update(new=successor, dual=digest(dual), phase=TRUST)
            elif phase in (TRUST, REPAIR, REMOVE, UNDO):
                mode = {TRUST:"dual", REPAIR:"dual", REMOVE:"new", UNDO:"old"}[phase]
                if tx["cursor"] < len(services):
                    service = services[tx["cursor"]]
                    if tx.get("recover"):
                        trust(folder, service, tx["recover"])
                        del tx["recover"]
                        checkpoint()
                    trust(folder, service, mode)
                    if service == "root":
                        log["caSha256"] = tx[mode]
                    tx["cursor"] += 1
                elif phase == TRUST:
                    tx.update(phase=SWITCH, cursor=0)
                elif phase == REPAIR:
                    tx.update(phase=HOLD, cursor=0)
                elif phase == REMOVE:
                    tx.update(phase=FINISH)
                else:
                    custody(folder, tx, "revert")
                    log.pop("signer", None)
                    tx.update(phase=m.DONE, result="RITORNO")
            elif phase == SWITCH:
                for role in tx["leaves"]:
                    leaf = Path(rows[role]["certificate"])
                    end, = expiry.dates(leaf)
                    tx["latest"] = max(tx["latest"], end)
                    proof(folder, table, role, pin, old)
                until = deadline(now, tx["overlapDays"], tx["latest"])
                end, = expiry.dates(new)
                if until + tx["advance"]*DAY >= end:
                    # The pending issuer aged while a client was unavailable.
                    tx.update(phase=UNDO, cursor=0)
                else:
                    tx.update(phase=ACTIVATE, until=until)
            elif phase == ACTIVATE:
                custody(folder, tx, "activate")
                log["signer"] = tx["new"]
                tx.update(phase=ISSUE)
            elif phase == ISSUE:
                remaining = [role for role in tx["leaves"] if role not in tx["completed"]]
                if not remaining:
                    tx.update(phase=HOLD)
                else:
                    role = remaining[0]
                    if "child" not in tx:
                        tx["child"] = dict(role=role, phase=m.DUE, days=config[role]["days"],
                                           initial=False, rollover=True, attempt=os.urandom(32).hex(), signer=tx["new"])
                        checkpoint()
                    child = tx["child"]
                    adapter = adapters.Internal(folder, role, rows[role], inv, child)
                    m.transition(child, adapter, checkpoint, now, retry)
                    if child["phase"] == m.WAIT:
                        return
                    del tx["child"]
                    if child["result"] == "RITORNO":
                        raise OSError
                    tx["completed"][role] = child
                    items[role] = dict(child, binding=digest(json.dumps(rows[role], sort_keys=True).encode()))
            elif phase == REVERT:
                if tx["completed"]:
                    role = list(reversed(tx["completed"]))[0]
                    child = tx["completed"][role]
                    adapter = adapters.Internal(folder, role, rows[role], inv, child)
                    if adapter.valid_old():
                        adapter.publish(True)
                        adapter.verify(True)
                        del tx["completed"][role]
                        items[role] = dict(phase=m.OK)
                    else:
                        tx.update(phase=ISSUE)
                else:
                    tx.update(phase=UNDO, cursor=0)
            elif phase == HOLD:
                if common.overlap_time(now) < tx["until"]:
                    return
                for role in tx["leaves"]:
                    proof(folder, table, role, pin, new)
                if "semantic" in services:
                    trust(folder, "semantic", "application")
                tx.update(phase=REMOVE, cursor=0)
            elif phase == FINISH:
                for role in tx["leaves"]:
                    proof(folder, table, role, pin, new)
                if "semantic" in services:
                    trust(folder, "semantic", "application")
                custody(folder, tx, "finish")
                log.pop("signer", None)
                tx.update(phase=m.DONE, result="RINNOVATO")
            else:
                raise ValueError
        except Exception as error:
            if phase in (TRUST, REMOVE) and tx["cursor"] < len(services):
                tx["recover"] = "old" if phase == TRUST else "dual"
                checkpoint()
                try:
                    trust(folder, services[tx["cursor"]], tx["recover"])
                    del tx["recover"]
                except Exception:
                    pass
            print("ca", phase, type(error).__name__, flush=True)
            m.wait(tx, now, retry)
        checkpoint()
        if tx["phase"] == m.WAIT:
            return
