"""Sintesi dei soli campi pubblicabili. Le date del sito sono in secondi UTC."""
from dataclasses import dataclass
import math

from tools.site_profile import expiry, renewal_state
from tools.platform_restart.recovery import ALARM, WINDOW

DAY = expiry.DAY


@dataclass(frozen=True)
class Result:
    level: int
    cause: str
    automatic: str = "OUF ripete il controllo"
    human: str = "nessun intervento"
    since: float | None = None
    maintenance: bool = False
    status: int = 0  # 3 copertura incompleta, 75 attesa ripetibile


def fresh(at, now, limit):
    if type(at) not in (int, float) or not 0 <= now-at <= limit:
        raise ValueError


def disk(points, now, total, free):
    """Una misura all'ora, fino a sette giorni sullo stesso volume."""
    if not 0 <= free <= total or total <= 0:
        raise ValueError
    points[:] = [p for p in points if 0 < now-p[0] <= 7*DAY and p[1] == total][-168:]
    base = points[0] if points else None
    if not points or now-points[-1][0] >= 3600:
        points.append([now, total, free])
    days = math.inf
    trend = "campioni insufficienti per la stima"
    if base and now-base[0] >= DAY:
        if base[2] > free:
            days = free * (now-base[0]) / (base[2]-free) / DAY
            trend = f"pieno stimato tra {days:.1f} giorni"
        else:
            trend = "nessuna crescita netta"
    level = 2 if not free else int(free <= total*.15 or days <= 7)
    return Result(level, f"libero {100*free/total:.1f}% ({free/2**30:.2f} GiB), {trend}",
                  "OUF misura la crescita senza cancellare file",
                  "verificare conservazione e spazio, estendere il volume" if level else "nessun intervento")


def memory(text, reserve):
    values = {k: int(v.split()[0]) for k, v in
              (s.split(":", 1) for s in text.splitlines()) if k in ("MemTotal", "MemAvailable")}
    total, free = values["MemTotal"], values["MemAvailable"]
    if not 0 <= free <= total or total <= 0:
        raise ValueError
    low = free < max(total*.1, reserve*1024)
    return Result(int(low), f"disponibili {free//1024} MiB, riserva {reserve} MiB",
                  "OUF mantiene i limiti dei servizi",
                  "verificare i consumi e gli arresti per memoria" if low else "nessun intervento")


def service(row, now):
    status = row["status"]
    if status in ("fermo", "arresto richiesto"):
        return Result(2, status, "il guardiano interviene solo sulle cadute previste",
                      "verificare arresto e giornale con ouf-stato")
    if status != "in esecuzione":
        return Result(1, status if status in ("al cancello", "in ripartenza") else "verifica sospesa",
                      "il guardiano ricontrolla", "verificare il cancello e ouf-stato")
    if any(sum(0 <= now-t < WINDOW for t in row.get(k, [])) >= ALARM for k in ("recent", "failures")):
        return Result(1, "ripartenze o errori ripetuti", "il guardiano applica le attese",
                      "verificare giornale e memoria")
    if "oom" in row and 0 <= now-row["oom"] < WINDOW:
        return Result(1, "memoria esaurita di recente", "il guardiano verifica la ripartenza",
                      "controllare i limiti di memoria", row["oom"])
    return Result(0, status)


def deadline(end, now, automatic, limit):
    days = (end-now)/DAY
    level = 2 if days <= 0 else int(days <= limit)
    return Result(level, "certificato scaduto" if level == 2 else f"validità residua {days:.1f} giorni",
                  "rinnovo automatico previsto" if automatic else "OUF controlla la scadenza",
                  "verificare rinnovo e catena TLS" if level else "nessun intervento")


def certificate(row, checked, now):
    if row["level"] == expiry.UNKNOWN:
        return Result(1, "certificato da verificare", human="controllare ouf-certificati e la catena")
    end = expiry.instant(row["until"])
    alerts = row.get("alerts", [7, 14, 30, 60])
    if not alerts or max(alerts) < 7 or row["level"] != expiry.threshold(end-checked, alerts):
        raise ValueError
    if end > now and (row.get("phase") == "in attesa" or "pending" in row):
        return Result(1, "rinnovo non concluso", "OUF verifica il rinnovo",
                      "controllare il giornale di ouf-certificati")
    # Le foglie brevi con rinnovo automatico possono durare meno di 60 giorni.
    return deadline(end, now, row["automatic"], 7 if row["automatic"] else max(alerts))


def public(row, now):
    fresh(expiry.instant(row["completedAt"]), now, 300)
    ends = [row["until"][name] for name in ("api", "iam") if name in row.get("until", {})]
    if ends and min(ends) <= now:
        return deadline(min(ends), now, row["automatic"], 14)
    if row["phase"] != "attivo" or len(ends) != 2:
        return Result(1, "catena pubblica non confermata", "OUF ricontrolla entrambi i nomi",
                      "verificare DNS, Caddy e certificati")
    return deadline(min(ends), now, row["automatic"], 14)


def token(row, clock):
    now = clock[0]
    state = row["state"]
    fresh(row["since"], now, now)
    if state == renewal_state.CURRENT and row["exp"] > now and renewal_state.remaining(row, clock) >= -60:
        return Result(0, "rinnovo regolare")
    if state == renewal_state.REQUESTING and 0 <= now-row["at"] < 60 and row["exp"] > now:
        return Result(0, "rinnovo in corso")
    expired = row.get("exp", 0) <= now
    reason = "rinnovo in ritardo" if state == renewal_state.CURRENT else renewal_state.REASONS[row["reason"]]
    return Result(2 if expired else 1, ("token non valido, " if expired else "") + reason,
                  "il produttore gestisce i tentativi", "verificare IAM e ouf-stato",
                  row["since"] if state != renewal_state.CURRENT else None)


def copies(receipt, ack, now):
    """La data di una conferma non ringiovanisce una vecchia copia."""
    import re
    def captured(row):
        if not (re.fullmatch("[0-9]{20}", row["folder"]) and re.fullmatch("[0-9a-f]{64}", row["pin"])):
            raise ValueError
        at = int(row["folder"])//1000000
        fresh(at, now, now)
        return at
    at = captured(receipt)
    message = f"prodotta {(now-at)/3600:.1f} ore fa"
    if not ack:
        return Result(1, message+", mai aperta con la chiave del custode",
                      human="prelevare e aprire la copia sul PC del custode")
    previous = captured(ack)
    valid = (previous == ack["captured"] and previous <= ack["when"] <= now
             and ack["folder"] <= receipt["folder"]
             and (ack["folder"] != receipt["folder"] or ack["pin"] == receipt["pin"]))
    if not valid:
        return Result(1, message+", conferma esterna incoerente", human="verificare le ricevute")
    stale = now-previous >= 2*DAY
    if stale:
        message = "copia vecchia fuori macchina · "+message
    if ack["folder"] != receipt["folder"]:
        message += ", ultima in attesa di prelievo"
    return Result(int(stale), message+f", copia verificata fuori macchina di {(now-previous)/3600:.1f} ore fa",
                  human="controllare timer e prelievo sul PC" if stale else "nessun intervento")


def backup(path, spec, now):
    """La corsia del salvataggio possiede formato, destinazione e periodicità."""
    import json
    row = json.loads(expiry.read(path))
    at = expiry.instant(row[spec["date"]])
    fresh(at, now, now)
    if row[spec["field"]] != spec["success"]:
        return Result(1, "ultimo salvataggio non riuscito", human="verificare il giornale dei salvataggi", since=at)
    age = (now-at)/3600
    if age > spec["hours"]:
        return Result(1, f"ultima conferma {age:.1f} ore fa", human="controllare il timer dei salvataggi",
                      since=at+spec["hours"]*3600)
    return Result(0, f"salvataggio confermato {age:.1f} ore fa")
