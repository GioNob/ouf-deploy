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

from tools.platform_restart.profile import canonical
from tools.platform_restart.identity import reserve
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


def configure_mail(host, port, sender, recipient, *, encryption="tls", user="", password_file="", substitute=""):
    smtp = dict(host=host, port=port, From=sender, To=recipient, encryption=encryption,
                user=user, passwordFile=password_file, substitute=substitute)
    monitor.validate_mail(smtp)
    if user:
        monitor.password(password_file)
    cfg = site.load(CONFIG)
    if os.name == "posix" and CONFIG.stat().st_mode & 0o077:
        raise PermissionError
    if cfg.get("smtp") != smtp:
        if monitor.previous(STATE).get("pending"):
            raise ValueError("posta ancora in coda")
        monitor.save(CONFIG, dict(cfg, smtp=smtp))


def test_mail():
    smtp = site.load(CONFIG).get("smtp")
    if not smtp:
        raise ValueError("destinatario non configurato")
    monitor.validate_mail(smtp)
    # Il tentativo incerto sopravvive anche alla perdita del processo.
    path = CONFIG.with_name("prova-posta.json")
    pin = hashlib.sha256(canonical(smtp)).hexdigest()
    item = site.load(path) if path.exists() else {}
    if item.get("pin") != pin:
        item = dict(monitor.message(["OUF · prova di consegna della posta"], {}, []), pin=pin)
        monitor.save(path, item)
    monitor.deliver(smtp, item["text"], message_id=item["id"])
    path.unlink()


def outcome(rows):
    states = {row.status or (2 if row.level else 0) for row in rows.values()}
    return next((code for code in (2, 75, 3) if code in states), 0 if rows else 3)


def execute(mode, args=None):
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
        reserve(lambda: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB),
                wait=mode in ("configura-posta", "prova-posta"))
        if mode == "configura-posta":
            port = args.porta if args.porta is not None else (587 if args.cifratura == "starttls" else 465)
            configure_mail(args.host, port, args.mittente, args.destinatario, encryption=args.cifratura,
                           user=args.utente, password_file=args.file_password, substitute=args.sostituto)
            print("Posta configurata. Verificare con ouf-salute prova-posta.")
            return 0
        if mode == "prova-posta":
            test_mail()
            print("Prova accettata dal relay. Verificare la ricezione nella casella.")
            return 0
        cfg = site.load(CONFIG)
        samples = monitor.previous(STATE)["samples"]
        now = time.time()
        rows = site.Site(cfg, samples, now).collect()
        mail = partial(monitor.deliver, cfg["smtp"]) if cfg.get("smtp") else None
        monitor.update(STATE, rows, samples, time.time(), mail)
        code = outcome(rows)
        if monitor.previous(STATE).get("retry") and code != 2:
            code = 75
        print("Configurazione letta, riepilogo aggiornato.")
        for module in owners.MODULES:
            names = owners.signals(module)
            reader = rows.get("Lettore attese "+module)
            print(module, len(names), *names, "·", reader.cause if reader else "lettura sospesa")
            if reader is None and code == 0:
                code = 3
        print("Esito", code, {0:"regolare", 2:"anomalie", 3:"copertura incompleta", 75:"attesa"}[code])
        # systemd attesta la configurazione solo dopo il salvataggio.
        return 0 if getattr(args, "timer", False) else code


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest="mode")
    sub.add_parser("prepara", help="stampa la configurazione iniziale").add_argument("root", type=Path)
    sub.add_parser("prova", help="lettura senza invio e senza scrittura")
    sub.add_parser("moduli", help="disponibilità, incidenti e coda dei cinque moduli")
    sub.add_parser("colonne", help="elenca i nomi candidati già leggibili nei cinque moduli")
    check = sub.add_parser("controlla", help="aggiorna il riepilogo ed eventualmente avvisa")
    check.add_argument("--timer", action="store_true", help="conferma il salvataggio e registra l’esito nel journal")
    sub.add_parser("leggi", help="mostra il riepilogo")
    mail = sub.add_parser("configura-posta", allow_abbrev=False)
    mail.add_argument("--host", required=True)
    mail.add_argument("--porta", type=int)
    mail.add_argument("--cifratura", choices=("tls","starttls"), default="tls")
    mail.add_argument("--utente", default="")
    mail.add_argument("--file-password", default="")
    mail.add_argument("--sostituto", default="")
    mail.add_argument("--mittente", required=True)
    mail.add_argument("--destinatario", required=True, action="append")
    sub.add_parser("prova-posta")
    args = parser.parse_args()
    if args.mode == "configura-posta" and bool(args.utente) != bool(args.file_password):
        mail.error("indicare insieme --utente e --file-password")
    try:
        if args.mode == "prepara":
            print(json.dumps(template(args.root), indent=2))
            return 0
        return execute(args.mode or "leggi", args)
    except (monitor.Uncertain, OSError) as exc:
        if isinstance(exc, (BlockingIOError, TimeoutError, ConnectionError)):
            print("Salute · risorsa in attesa, ripetere il comando.", file=sys.stderr)
            return 75
        if args.mode in ("configura-posta", "prova-posta") and not isinstance(exc, (PermissionError, FileNotFoundError)):
            print("Posta · attesa del blocco o del relay TLS · ripetere lo stesso comando.", file=sys.stderr)
            return 75
        print("Salute · accesso alle risorse · verificare file, permessi e timer.", file=sys.stderr)
        return 3
    except Exception:
        if args.mode in ("configura-posta", "prova-posta"):
            print("Posta · configurazione o coda · verificare relay, destinatario e consegne pendenti.",
                  file=sys.stderr)
            return 3
        print("OUF — da guardare · controllo incompleto. Verificare configurazione, "
              "accesso alle ricevute e timer concorrenti.", file=sys.stderr)
        return 3
