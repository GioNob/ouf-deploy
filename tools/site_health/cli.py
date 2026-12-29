"""Durante la copia a freddo il timer è sospeso e si legge il fermo in corso."""
import argparse
from copy import deepcopy
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import sys
import time

from . import monitor, owners, site

CONFIG = Path("/etc/ouf/salute/sito.json")
STATE = Path("/var/lib/ouf-salute/salute.json")


def template(root):
    root = root.resolve(strict=True)
    path = root/"servizi/live/d213.json"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    batch = site.pinned(path, digest)
    if batch["status"] != "CREATED":
        raise ValueError
    return dict(root=str(root), batchSha256=digest, volumes=[], latencyMs=1000,
                reserveMiB=batch["recovery"]["reserveMiB"], modules=deepcopy(owners.SOURCES))


def execute(mode):
    if mode == "leggi":
        now = time.time()
        row = site.night(site.COPY_ROOT, now)
        if row.maintenance or row.level or row.since is not None:
            print(monitor.render("OUF", vars(row)))
            return row.level
        code, text = monitor.read(STATE, now)
        print(text)
        return code
    cfg = site.load(CONFIG)
    if not cfg.keys() <= {"root", "batchSha256", "volumes", "reserveMiB", "latencyMs",
                          "modules", "backup", "smtp"} or not cfg.get("modules", {}).keys() <= set(owners.MODULES):
        raise ValueError
    if mode == "colonne":
        batch = site.pinned(Path(cfg["root"])/"servizi/live/d213.json", cfg["batchSha256"])
        failed = 0
        for module in owners.MODULES:
            try:
                columns = list(owners.catalogue(module, batch["receipts"][module]))
                print(module, *columns or ["nessuna colonna candidata visibile"], sep="\n  ")
            except Exception:
                print(module, "lettura non disponibile, verificare servizio libpq e autorizzazioni")
                failed = 1
        return failed
    if mode in ("prova", "moduli"):
        reader = site.Site(cfg, {}, time.time())
        rows = reader.modules() if mode == "moduli" else reader.collect()
        for key, row in rows.items():
            print(monitor.render(key, dict(vars(row), since=row.since or time.time())))
        level = max(v.level for v in rows.values())
        status = monitor.label(level, any(v.maintenance for v in rows.values()))
        print("OUF", mode, "—", status, "· prova senza salvataggio e senza invio.")
        return level
    import fcntl
    os.umask(0o077)
    STATE.parent.mkdir(mode=0o700, exist_ok=True)
    with (STATE.parent/"lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        samples = monitor.previous(STATE)["samples"]
        now = time.time()
        rows = site.Site(cfg, samples, now).collect()
        mail = partial(monitor.deliver, cfg["smtp"]) if cfg.get("smtp") else None
        monitor.update(STATE, rows, samples, time.time(), mail)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="mode")
    sub.add_parser("prepara", help="stampa la configurazione iniziale").add_argument("root", type=Path)
    sub.add_parser("prova", help="lettura senza invio e senza scrittura")
    sub.add_parser("moduli", help="disponibilità, incidenti e coda dei cinque moduli")
    sub.add_parser("colonne", help="elenca i nomi candidati già leggibili nei cinque moduli")
    sub.add_parser("controlla", help="aggiorna il riepilogo ed eventualmente avvisa")
    sub.add_parser("leggi", help="mostra il riepilogo")
    args = parser.parse_args()
    try:
        if args.mode == "prepara":
            print(json.dumps(template(args.root), indent=2))
            return 0
        return execute(args.mode or "leggi")
    except Exception:
        print("OUF — da guardare · controllo incompleto. Verificare configurazione, "
              "accesso alle ricevute e timer concorrenti.", file=sys.stderr)
        return 3
