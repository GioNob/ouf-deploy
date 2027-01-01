"""Passaggio di autorità nel giornale del gestore. Nessuna chiave CA in questo processo."""
import hashlib
import json
import os
import time
from pathlib import Path

from . import adapters, common
from .identity import future, validate
from tools.site_profile import expiry
from . import flow, model
from .model import (CREATE, PRODUCE, TRUST, DUAL, DELIVER, ACK, HOLD, PROVE,
                    REMOVE, SINGLE, FINISH, RETURN, BACK, UNDO, OLD, DISCARD)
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
    allowed = {"root", *map(flow.service, json.loads(expiry.read(folder/"giornale.json"))["items"]["ca"]["leaves"])}
    adapters.worker(folder, role, allowed, "ouf-fiducia.service", 600)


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
    from . import settings
    inv, rows = table["inventory"], table["rows"]
    pin = active_pin(log, inv)
    ca = Path(inv["root"])/"ca.pem"
    end, = expiry.dates(ca, file_pin=pin)
    cfg = config["ca"]
    if not force and end-now > cfg["advance"]*DAY and not future(ca, time.time()):
        return None
    if not settings.allowed(now, cfg):
        return {"due": True}
    leaves = sorted(k for k, r in rows.items() if r["adapter"] == "internal")
    if not leaves:
        raise ValueError("Nessuna identità interna")
    adapters.atomic(folder/"previous.pem", expiry.read(ca))
    return dict(phase=CREATE, role="ca", days=cfg["days"], advance=cfg["advance"], old=pin,
                overlapDays=cfg["overlapDays"], binding=binding(table), attempt=os.urandom(32).hex(),
                leaves=leaves, services=["root", *[k for k in leaves if k not in ("authorization", "postgres")]],
                completed={}, latest=0, oldEnd=end, since=now)


def retained(folder, tx):
    paths = [folder/(pin+".pem") for pin in tx.get("expired", [])]
    if any(digest(expiry.read(p)) != p.stem for p in paths):
        raise ValueError("Ancora conservata diversa")
    return paths


def bundle(folder, tx):
    paths = [folder/"previous.pem", *retained(folder, tx), folder/"successor.pem"]
    return b"".join(expiry.read(p).rstrip()+b"\n" for p in paths[:-1])+expiry.read(paths[-1])


def advance(table, folder, log, config, checkpoint, now, returning=False):
    from . import manager as m, settings
    items, rows = log["items"], table["rows"]
    tx = items["ca"]
    if tx["binding"] != binding(table):
        raise ValueError("Inventario cambiato durante il passaggio")
    retry = config["ca"]["retryMinutes"]
    leaves, services = tx["leaves"], tx["services"]
    old, new = folder/"previous.pem", folder/"successor.pem"

    def adapter(role):
        inv = dict(table["inventory"], caSha256=active_pin(log, table["inventory"]))
        return adapters.Internal(folder, role, rows[role], inv, tx["completed"][role])

    def valid():
        return (not tx.get("sealed") and not tx.get("forwardOnly") and now < tx["oldEnd"]
                and all(k in tx["completed"] and adapter(k).valid_old() for k in leaves))

    if returning:
        if tx["phase"] not in model.REVERSIBLE or not valid():
            raise ValueError("Ritorno non disponibile durante questo passo")
        flow.move(tx, RETURN)
        checkpoint()
    if not returning and now < tx.get("retry", 0) and not tx.get("paused"):
        return

    def batch(roles, effect):
        flow.each(tx, roles, effect, checkpoint, now, retry)

    def create():
        if "new" not in tx:
            custody(folder, tx, "create")
        successor = digest(expiry.read(new))
        if successor == tx["old"]:
            raise ValueError("Autorità invariata")
        end, = expiry.dates(new)
        dual = bundle(folder, tx)
        tx.update(new=successor, dual=digest(dual), end=end)
        checkpoint()
        custody(folder, tx, "activate")
        log["signer"] = successor

    def produce(role):
        children = tx["completed"]
        if role not in children:
            children[role] = dict(role=role, phase=m.DUE, days=config[role]["days"],
                                  initial=False, rollover=True, attempt=os.urandom(32).hex(), signer=tx["new"])
            checkpoint()
        child = children[role]
        target = adapter(role)
        if child["signer"] != tx["new"]:
            child.update(signer=tx["new"], attempt=os.urandom(32).hex(), phase=m.DUE)
            if child.get("hashes"):
                child["allowed"] = child.pop("hashes")
            child.pop("new", None)
            checkpoint()
            target = adapter(role)
        if child["phase"] == m.DUE:
            target.issue()
            if "allowed" in child:
                hashes = child.pop("allowed")
                child["hashes"][0] = hashes[0]
                child["hashes"].extend(hashes[1:])
            child.update(phase=m.ISSUED)
        elif target.refresh_expired(now + config[role]["advance"]*DAY):
            child.update(phase=m.ISSUED)

    def publish(role, back=False):
        target = adapter(role)
        child = tx["completed"][role]
        if "old" not in child:
            ordinary = items.get(role, {})
            if ordinary.get("phase") not in (None, m.OK, m.DONE) and ordinary.get("hashes"):
                # The interrupted pair may be torn. Admit only committed sides,
                # never make it a rollback target.
                if ordinary["binding"] != binding(rows[role]):
                    raise ValueError("Riga cambiata durante un rinnovo")
                child["hashes"].extend(ordinary["hashes"])
                child.update(old=None, initial=ordinary.get("initial", False))
                tx["forwardOnly"] = True
            else:
                target.capture()
            if child.get("old"):
                end, = expiry.dates(target.old[0], child["old"])
                tx["latest"] = max(tx["latest"], end)
            checkpoint()
        target.publish(back)
        child["phase"] = m.LIVE

    def confirm(role, back=False):
        child = tx["completed"][role]
        if child.get("refresh") and not back:
            publish(role)
            del child["refresh"]
            checkpoint()
        adapter(role).verify(back)
        child.update(phase=m.DONE, result="RITORNO" if back else "RINNOVATO")
        items[role] = dict(child, binding=binding(rows[role]), slot=settings.slot(now, config[role]))

    def verify():
        # The relay checks the M8 receiver pin as well as its own client identity.
        batch(sorted(leaves, key=lambda role:role == "authorization"), confirm)
        tx.setdefault("until", deadline(now, tx["overlapDays"], tx["latest"]))

    def deploy(mode):
        def write(service):
            trust(folder, service, mode)
            if service == "root":
                log["caSha256"] = tx[mode]
        batch(services, write)

    def proofs():
        # A partial previous sweep is never a fresh quorum.
        if tx["phase"] in (SINGLE, OLD):
            for role in leaves:
                trust(folder, role, "loaded")
        for role in leaves:
            proof(folder, table, role, active_pin(log, table["inventory"]),
                  old if tx["phase"] == OLD else new)
        if tx["phase"] == PROVE:
            trust(folder, "root", "quorum")

    def stage():
        batch(leaves, lambda role: trust(folder, role, "stage"))
        tx["switched"] = True

    effects = {
        CREATE: create, PRODUCE: lambda: batch(leaves, produce),
        TRUST: lambda: deploy("dual"), DUAL: stage,
        DELIVER: lambda: batch(leaves, publish), ACK: verify, PROVE: proofs,
        REMOVE: lambda: deploy("new"), SINGLE: proofs,
        FINISH: lambda: custody(folder, tx, "finish"),
        RETURN: lambda: batch(leaves, lambda k: publish(k, True)),
        BACK: lambda: batch(sorted(leaves, key=lambda role:role == "authorization"), lambda k: confirm(k, True)),
        UNDO: lambda: deploy("old"), OLD: proofs,
        DISCARD: lambda: custody(folder, tx, "revert"),
    }
    try:
        if digest(expiry.read(old)) != tx["old"]:
            raise ValueError("Predecessore inatteso")
        phase = tx["phase"]
        if tx.get("paused"):
            custody(folder, tx, "activate")
            log["signer"] = tx["new"]
            del tx["paused"]
            checkpoint()
        if not returning and now < tx.get("retry", 0):
            return
        if phase != CREATE and digest(expiry.read(new)) != tx["new"]:
            raise ValueError("Successore inatteso")
        # A leaf must end strictly before its issuer. Include staged lifetimes
        # even if settings have changed since the interrupted issuance.
        if "new" in tx and phase not in (model.REPLACE, FINISH, DISCARD, *model.TERMINAL):
            days = max(max(config[k]["days"], tx["completed"].get(k, {}).get("days", 0))
                       for k in leaves)
            # now is the scheduling sample. Issuance can finish after that
            # sample. Check notBefore at observation, as for the original CA.
            if tx["end"] <= now + days*DAY or future(new, time.time()):
                # Commit before retiring the key. A clock correction after
                # a lost reply must still resume the replacement.
                flow.move(tx, model.REPLACE)
                checkpoint()
                phase = model.REPLACE
        if phase == model.REPLACE:
            adapters.atomic(folder/(tx["new"]+".pem"), expiry.read(new))
            custody(folder, tx, "revert")
            tx.setdefault("expired", []).append(tx.pop("new"))
            tx.setdefault("priorPins", []).append(tx.pop("dual"))
            tx.update(attempt=os.urandom(32).hex(), forwardOnly=True, sealed=False)
            tx.pop("until", None)
            flow.move(tx, CREATE)
            checkpoint()
            phase = CREATE
        if phase == HOLD and any(items.get(k, {}).get("phase") not in (None, m.OK, m.DONE) for k in leaves):
            return  # The manager resumes those ordinary deliveries this tick.
        if phase in (UNDO, OLD) and not valid():
            flow.move(tx, model.maintenance(phase, previous_expired=True))
            checkpoint()
        if phase in (RETURN, BACK) and not valid():
            flow.move(tx, model.maintenance(phase, previous_expired=True))
            checkpoint()
        if phase in (TRUST, DUAL, DELIVER, ACK, HOLD, PROVE, REMOVE, SINGLE):
            for role, child in tx["completed"].items():
                if child.get("new") and adapter(role).refresh_expired(now + config[role]["advance"]*DAY):
                    child.update(phase=m.ISSUED)
                    if model.ordinary_refresh(phase, tx.get("sealed")):
                        child["refresh"] = True
                        flow.move(tx, ACK)
                    elif phase not in (TRUST, DUAL):
                        flow.move(tx, model.maintenance(phase, expired=True))
                    checkpoint()
        flow.drive(tx, effects, checkpoint, can_return=valid,
                   elapsed=lambda: common.overlap_time(now) >= tx["until"])
    except Exception as error:
        count = tx.get("failures", 0)
        tx.update(failures=count+1, reason=flow.report("ca", error))
        if isinstance(error, flow.Blocked):
            tx["blocked"] = True
            tx.pop("retry", None)
        else:
            tx["retry"] = now+3 if isinstance(error, flow.Pending) else model.retry(count, now, retry)
        checkpoint()
        return
    for field in ("retry", "reason", "failures", "blocked"):
        tx.pop(field, None)
    if tx["phase"] in model.TERMINAL:
        log.pop("signer", None)
        tx.update(result="RITORNO" if tx["phase"] == model.RETURNED else "RINNOVATO", phase=m.DONE)
    checkpoint()
