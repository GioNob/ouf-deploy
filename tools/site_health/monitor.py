"""Un solo checkpoint locale per riepilogo, campioni e consegna degli episodi."""
from datetime import datetime, timezone
from email.message import EmailMessage
import json
import re
import smtplib
import ssl

from tools.platform_restart.profile import save
from tools.site_profile.expiry import read as bounded
from .checks import fresh

LABELS = ("sano", "da guardare", "fermo")
STALE = 360


def date(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds")


def render(key, row):
    line = f"{key} — {LABELS[row['level']]} dal {date(row['since'])} · {row['cause']}"
    if row["level"]:
        line += f"\n  Automatico — {row['automatic']}. Persona — {row['human']}."
    return line


def previous(path):
    try:
        data = json.loads(bounded(path))
    except FileNotFoundError:
        return dict(rows={}, samples={}, sent={}, retry=0)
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
        extra.append(f"{counts[2]} fermi · {counts[1]} da guardare · {counts[0]} sani")
        return level, "\n".join([f"OUF — {LABELS[level]} · verifica {date(data['at'])} · "
                                 f"posta {data['mail']}", *extra, *(render(k, rows[k]) for k in order)])
    except (OSError, ValueError, KeyError, TypeError, IndexError, OverflowError):
        return 1, "OUF — da guardare · riepilogo assente o illeggibile. Controllare ouf-salute.timer."


class Uncertain(Exception):
    """La connessione è caduta e il server potrebbe aver accettato il messaggio."""


def deliver(config, text):
    msg = EmailMessage()
    msg["Subject"] = "OUF · variazione dello stato del sito"
    for field in ("From", "To"):
        address = config[field]
        if not re.fullmatch(r"[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+", address):
            raise ValueError
        msg[field] = address
    msg.set_content(text)
    # Relay SMTP TLS implicito con certificato verificato, senza password locali.
    server = smtplib.SMTP_SSL(config["host"], config.get("port", 465),
                              timeout=8, context=ssl.create_default_context())
    try:
        try:
            server.send_message(msg)
        except (smtplib.SMTPResponseException, smtplib.SMTPRecipientsRefused):
            raise
        except OSError as exc:
            raise Uncertain from exc
    finally:
        server.close()


def update(path, results, samples, now, mail):
    old = previous(path)
    rows = {}
    for key, result in results.items():
        prior = old["rows"].get(key)
        since = result.since if result.since is not None else now
        fresh(since, now, now)
        if prior and bool(prior["level"]) == bool(result.level):
            since = min(prior["since"], since)
        rows[key] = dict(vars(result), since=since)
    data = dict(at=now, rows=rows, samples=samples, sent=old["sent"],
                mail="attiva" if mail else "spenta", retry=old["retry"], pending=old.get("pending", False))
    opened = {k: v["since"] for k, v in rows.items() if v["level"]}
    # Una fonte scomparsa non prova la chiusura. Si attende una lettura positiva.
    closed = sorted(k for k in data["sent"] if k in rows and not rows[k]["level"])
    started = sorted(opened.keys()-data["sent"].keys())
    events = ["apertura · "+render(k, rows[k]) for k in started]
    events += [f"chiusura · {k} dal {date(data['sent'][k])}, rientrato il {date(now)}" for k in closed]
    if mail and events and now >= data["retry"]:
        # Prenotare prima dell'invio evita duplicati anche dopo un arresto tra DATA e risposta.
        data.update(sent={k:v for k,v in (data["sent"] | opened).items() if k not in closed},
                    pending=True, retry=0)
        save(path, data)
        try:
            mail("\n".join(events))
        except Uncertain:
            return
        except (OSError, ValueError, TypeError, KeyError):
            data.update(sent=old["sent"], pending=False, retry=now+900)
        else:
            data["pending"] = False
    elif not events:
        data["retry"] = 0
    save(path, data)
