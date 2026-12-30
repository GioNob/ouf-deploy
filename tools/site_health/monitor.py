"""Un solo checkpoint locale per riepilogo, campioni e consegna degli episodi."""
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import make_msgid
import json
import os
import re
import smtplib
import ssl
import stat

from tools.platform_restart.profile import save
from .checks import fresh

LABELS = ("sano", "da guardare", "fermo")
STALE = 360
CAPACITY = 16
RETENTION = 7*86400


def date(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds")


def label(level, maintenance):
    return "manutenzione" if not level and maintenance else LABELS[level]


def render(key, row):
    line = f"{key} — {label(row['level'], row.get('maintenance'))} dal {date(row['since'])} · {row['cause']}"
    if row["level"]:
        line += f"\n  Automatico — {row['automatic']}. Persona — {row['human']}."
    return line


def previous(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return dict(rows={}, samples={}, sent={}, retry=0)
    # La coda privata può superare il limite di una singola sorgente.
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (
            os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o022)):
        raise ValueError
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError
        data = json.load(stream)
    if not all(isinstance(data[k], dict) for k in ("sent", "rows", "samples")):
        raise ValueError
    return data


def read(path, now):
    try:
        data = previous(path)
        rows = data["rows"]
        if not rows:
            raise ValueError
        level = max(row["level"] for row in rows.values())
        extra = []
        if not 0 <= now-data["at"] <= STALE:
            level = max(level, 1)
            extra.append("Dati scaduti o orologio incoerente. Verificare ouf-salute.timer.")
        if data.get("retry") or data.get("pending"):
            level = max(level, 1)
            extra.append("Consegna posta non confermata. Controllare il server di posta.")
        order = sorted(rows, key=lambda k: (-rows[k]["level"], k))
        counts = [sum(r["level"] == n for r in rows.values()) for n in range(3)]
        paused = sum(1 for r in rows.values() if r.get("maintenance") and not r["level"])
        extra.append(f"{counts[2]} fermi · {counts[1]} da guardare · {counts[0]-paused} sani"
                     + (f" · {paused} in manutenzione" if paused else ""))
        return level, "\n".join([f"OUF — {label(level, paused)} · verifica {date(data['at'])} · "
                                 f"posta {data['mail']}", *extra, *(render(k, rows[k]) for k in order)])
    except (OSError, ValueError, KeyError, TypeError, IndexError, OverflowError):
        return 1, "OUF — da guardare · riepilogo assente o illeggibile. Controllare ouf-salute.timer."


class Uncertain(Exception):
    """La connessione è caduta e il server potrebbe aver accettato il messaggio."""


def validate_mail(config):
    if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", config["host"])
            or type(config.get("port", 465)) is not int or not 1 <= config.get("port", 465) <= 65535):
        raise ValueError
    for field in ("From", "To"):
        if not re.fullmatch(r"[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+", config[field]):
            raise ValueError


def deliver(config, text, *, message_id):
    validate_mail(config)
    msg = EmailMessage()
    msg["Message-ID"] = message_id
    msg["Subject"] = "OUF · variazione dello stato del sito"
    for field in ("From", "To"):
        msg[field] = config[field]
    msg.set_content(text)
    # Relay SMTP TLS implicito con certificato verificato, senza password locali.
    server = smtplib.SMTP_SSL(config["host"], config.get("port", 465),
                              timeout=8, context=ssl.create_default_context())
    try:
        try:
            if server.send_message(msg):
                raise smtplib.SMTPException("Destinatario rifiutato")
        except (smtplib.SMTPResponseException, smtplib.SMTPRecipientsRefused):
            raise
        except OSError as exc:
            raise Uncertain from exc
    finally:
        server.close()


def message(lines, opened, closed):
    return dict(id=make_msgid(domain="ouf.invalid"), text="\n".join(lines), opened=opened, closed=closed)


def apply_events(active, item):
    if active.keys() & item["opened"].keys() or not set(item["closed"]) <= active.keys():
        raise ValueError
    if not item.get("renewed", {}).keys() <= active.keys():
        raise ValueError
    active.update(item.get("renewed", {}))
    active.update(item["opened"])
    for key in item["closed"]:
        del active[key]


def compact(data, now, active):
    # La testa può avere già raggiunto il relay. Solo la coda non tentata
    # può cambiare identità. Conservare anche i rientri fra due aperture.
    pending = data["pending"]
    if len(pending) < 2 or (len(pending) <= CAPACITY and
                            pending[1].get("at", 0) > now-RETENTION):
        return
    before = data["sent"].copy()
    apply_events(before, pending[0])
    counts = {}
    for item in pending[1:]:
        for key, n in item.get("changes", dict.fromkeys([*item["closed"], *item["opened"]], 1)).items():
            counts[key] = counts.get(key, 0) + n
    lines = ["Variazioni accorpate per causa"]
    for key, n in sorted(counts.items()):
        status = "rientrato"
        if key in active:
            row = data["rows"].get(key)
            status = "aperto dal "+date(active[key])
            if row:
                status += " · "+row["cause"]
        lines.append(f"{key} · {n} variazioni · {status}")
    item = message(lines, {k:active[k] for k in active.keys()-before.keys()},
                   sorted(before.keys()-active.keys()))
    # Anche un episodio riaperto deve trasferire la nuova data di inizio.
    item.update(at=now, changes=counts, renewed={k:active[k] for k in active.keys() & before.keys()
                                               if active[k] != before[k]})
    pending[1:] = [item]


def enqueue(data, now, enabled):
    # Proietta anche le variazioni in coda, senza anticipare la conferma SMTP.
    active = data["sent"].copy()
    for item in data["pending"]:
        apply_events(active, item)
    rows = data["rows"]
    opened = {k:rows[k]["since"] for k in sorted(rows) if enabled and rows[k]["level"] and k not in active}
    # Una fonte scomparsa non prova la chiusura. Si attende una lettura positiva.
    closed = sorted(k for k in active if k in rows and not rows[k]["level"])
    if opened or closed:
        lines = ["apertura · "+render(k, rows[k]) for k in opened]
        lines += [f"chiusura · {k} dal {date(active[k])}, rientrato il {date(now)}" for k in closed]
        item = dict(message(lines, opened, closed), at=now)
        data["pending"].append(item)
        apply_events(active, item)
    compact(data, now, active)


def update(path, results, samples, now, mail):
    old = previous(path)
    rows = {}
    for key, result in results.items():
        prior = old["rows"].get(key)
        since = result.since if result.since is not None else now
        fresh(since, now, now)
        if (prior and bool(prior["level"]) == bool(result.level)
                and prior.get("maintenance", False) == result.maintenance):
            since = min(prior["since"], since)
        rows[key] = dict(vars(result), since=since)
    pending = old.get("pending") or []
    if pending is True:
        # Il vecchio formato non conserva testo, identificativo né chiusure.
        # Riconfermare le aperture prima di inviare eventuali rientri.
        lines = ["Ultima consegna precedente incerta. Verificare eventuali rientri."]
        lines += [f"apertura · {k} dal {date(at)}" for k, at in old["sent"].items()]
        pending = [message(lines, old["sent"], [])]
        old["sent"] = {}
    data = dict(at=now, rows=rows, samples=samples, sent=old["sent"], pending=pending,
                mail="attiva" if mail else "spenta", retry=old["retry"] if pending else 0)
    data["delay"] = old.get("delay", 0) if pending else 0
    enqueue(data, now, bool(mail))
    save(path, data)
    if not mail or now < data["retry"]:
        return
    # Due invii al massimo per ciclo per recuperare anche con nuove variazioni.
    for item in pending[:2]:
        try:
            mail(item["text"], message_id=item["id"])
        except (Uncertain, OSError, ValueError, TypeError, KeyError):
            data["delay"] = min(3600, max(900, 2*data["delay"]))
            data["retry"] = now+data["delay"]
            save(path, data)
            return
        apply_events(data["sent"], item)
        pending.pop(0)
        data["retry"] = data["delay"] = 0
        save(path, data)
