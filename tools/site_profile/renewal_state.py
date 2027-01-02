"""One private record and one stable invocation lock per published file.

The timer is only a wake-up source. All states have an automatic exit.
No response body, grant, client secret, token, or key appears in the record.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import stat
import sys
import tempfile
import time

CURRENT, WAITING, REFUSED, REQUESTING = "CURRENT", "WAITING", "REFUSED", "REQUESTING"
DELAYS = (5, 15, 60, 120, 300)
# Also a refusal is probed again well before a 900 s token expires: a local check
# can be wrong for an instant, and nobody has to come and wake the service.
REFUSAL = 300
REASONS = {
    "OK": "aggiornato",
    "IN_FLIGHT": "richiesta iniziata, esito ancora incerto",
    "IAM": "IAM temporaneamente indisponibile o risposta persa",
    "RATE": "IAM ha chiesto di rallentare",
    "CLIENT": "IAM ha respinto la credenziale del client",
    "DENIED": "IAM ha rifiutato il client o lo scope",
    "CONFIG": "controllare configurazione, credenziale e fiducia TLS",
    "CHANGED": "ingressi cambiati durante il rinnovo",
    "CLAIMS": "token incompatibile con il profilo",
    "CLOCK": "tempi del token o orologio incoerenti",
    "STALE": "risposta tardiva o token precedente",
    "KEY": "chiave di firma assente o ambigua",
    "SIGNATURE": "firma o algoritmo non confermato",
    "STORAGE": "file non disponibile",
}


class Retry(Exception):
    def __init__(self, reason, *, refused=False, after=0):
        self.reason, self.refused, self.after = reason, refused, after
        super().__init__(reason)


def clock():
    # A monotonic deadline survives service restarts and NTP steps on the same host.
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip() if sys.platform == "linux" else "test"
    return time.time(), time.monotonic(), boot


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def record(profile, member):
    root = Path(profile["credential"]).parent.parent
    identity = fingerprint([profile["generation"], profile["directory"], member])
    return root / "renewals" / (identity + ".json")


@contextmanager
def locked(path):
    # A separate inode: replacing the JSON never releases another worker.
    path.parent.mkdir(mode=0o700, exist_ok=True)
    s = path.parent.lstat()
    if not stat.S_ISDIR(s.st_mode) or os.name == "posix" and (s.st_uid != os.geteuid() or s.st_mode & 0o077):
        raise PermissionError
    fd = os.open(path.with_suffix(".lock"), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if os.name == "posix":
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        yield
    finally:
        os.close(fd)


def save(path, row, *, reader_gid=None):
    save_bytes(path, json.dumps(row, allow_nan=False).encode("ascii"), reader_gid=reader_gid)


def save_bytes(path, raw, *, reader_gid):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="."+path.name+"-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            if reader_gid is not None and os.name == "posix":
                os.fchown(stream.fileno(), 0, reader_gid)
                os.fchmod(stream.fileno(), 0o440)
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        if os.name == "posix":
            fd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    finally:
        Path(tmp).unlink(missing_ok=True)


def remaining(row, now):
    wall, mono, boot = now
    if row["boot"] == boot:
        return row["mono"] + row["delay"] - mono
    # After a reboot, a clock set back must not add years to an existing wait.
    return min(row["delay"], row["next"] - wall)


def stamp(state, reason, delay, now, since=None, **fields):
    wall, mono, boot = now
    return dict(state=state, reason=reason, at=wall, since=wall if since is None else since,
                next=wall+delay, delay=delay, mono=mono, boot=boot, **fields)


def transition(path, inputs, work, intact):
    """Lock from the first observation through verification and both atomic replaces."""
    with locked(path):
        now = clock()
        try:
            row = json.loads(path.read_bytes())
            left = remaining(row, now)
            if row["boot"] != now[2] and left > 0:
                row.update(boot=now[2], mono=now[1], delay=left, next=now[0]+left)
                save(path, row)
        except (FileNotFoundError, ValueError, KeyError, TypeError):
            row, left = {}, 0
        changed = row.get("inputs") != inputs
        if left > 0 and (not changed or row.get("serverWait")):
            if row["state"] != CURRENT:
                return False
            if intact(row) and now[0] < row["exp"] - 15:
                return True
        previous = row.get("state")
        since = row.get("since") if previous and previous != CURRENT else now[0]
        failures = 0 if changed else row.get("failures", 0)
        # A killed client has no usable reply. Client credentials issue independent
        # bearer tokens. Never replay a response or reuse a refresh token.
        pending = stamp(REQUESTING, "IN_FLIGHT", 30, now, since, inputs=inputs, failures=failures,
                        iat=row.get("iat", 0), exp=row.get("exp", 0))
        save(path, pending)
        try:
            issued, expires, delay, files = work(pending)
        except Retry as error:
            failure = error
        except OSError:
            failure = Retry("STORAGE")
        except Exception:
            failure = Retry("CONFIG", refused=True)
        else:
            save(path, stamp(CURRENT, "OK", delay, clock(), inputs=inputs, failures=0,
                             iat=issued, exp=expires, files=files))
            return True

        now = clock()
        base = REFUSAL if failure.refused else DELAYS[min(failures, len(DELAYS)-1)]
        delay = base * random.uniform(.85, 1.15)
        if pending["exp"] > now[0]:
            delay = min(delay, max(30 if failure.refused else 5, (pending["exp"]-now[0])/3))
        after = failure.after if math.isfinite(failure.after) else 0
        state = REFUSED if failure.refused else WAITING
        save(path, stamp(state, failure.reason, max(after, delay), now, since,
                         inputs=inputs, failures=failures+1, serverWait=after > 0,
                         iat=pending["iat"], exp=pending["exp"]))
        return False


def pinned(path, expected):
    """A changed job cannot be trusted even for its state or credential paths."""
    try:
        raw = path.read_bytes()
    except OSError:
        raw = None
    fault = path.parent/"renewals"/path.name
    if raw is not None and hashlib.sha256(raw).hexdigest() == expected:
        if fault.exists():
            with locked(fault):
                fault.unlink(missing_ok=True)
        return raw
    # The service path and expected digest come from the installed unit.
    def refuse(_):
        raise Retry("CONFIG", refused=True)

    transition(fault, expected, refuse, lambda _: False)
    return None


def describe(profile, member, *, fault=None, with_state=False):
    """Render only fixed labels and numeric dates, even if a record is damaged."""
    def date(seconds):
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds")

    row = json.loads((fault or record(profile, member)).read_bytes())
    state = row["state"]
    if state not in (CURRENT, WAITING, REFUSED, REQUESTING):
        raise ValueError
    now = clock()
    left = remaining(row, now)
    healthy = state == CURRENT and row["exp"] > now[0] and left >= -60
    reason = REASONS[row["reason"]] if state != CURRENT or healthy else "rinnovo in ritardo"
    detail = f"{state} · {reason} dal {date(row['since'])} · prossimo tentativo {date(now[0]+left)}"
    if state in (REQUESTING, WAITING) and (left <= 0 or row["exp"] <= now[0] or row["boot"] != now[2]):
        detail += " · attesa scaduta, riavvio o token non valido"
        state = None  # No longer a bounded wait with a still valid previous token.
    return (healthy, detail, state) if with_state else (healthy, detail)


def reason(path):
    try:
        return json.loads(path.read_bytes())["reason"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def summaries(profile, name, *, with_state=False):
    """Report one shared refusal for the client and independent per-scope outcomes."""
    root = Path(profile["credential"]).parent.parent
    fault = root/"renewals"/name
    role = name[7:-5]
    if fault.exists():
        yield role, *describe(profile, None, fault=fault, with_state=with_state)
        return
    members = sorted(profile["files"])
    for member in members:
        if reason(record(profile, member)) == "CLIENT":
            yield role, *describe(profile, member, with_state=with_state)
            return
    for member in members:
        title = role+"/"+member
        if member == profile.get("keeper", {}).get("member"):
            title += " e chiave IAM"
        try:
            yield title, *describe(profile, member, with_state=with_state)
        except BlockingIOError:
            yield (title, False, "lettura temporaneamente occupata") + (("BUSY",) if with_state else ())
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            yield (title, False, "stato non disponibile") + ((None,) if with_state else ())


MIRROR_REASONS = {
    "OK": "verifica riuscita",
    "NETWORK": "rete non disponibile o risposta Git inattesa",
    "MEMORY": "memoria disponibile insufficiente per la costruzione",
    "CONTENT": "sorgenti incompatibili con il perimetro approvato",
    "BUILD": "archivio incompleto, sorgenti o verifica locale non valide",
    "SPACE": "spazio su disco insufficiente",
    "SEMANTIC": "attesa pubblicazione Semantic, ACK e indici v2/v3",
    "PREPARED": "copia pronta, attesa della finestra di manutenzione",
    "SWITCH": "cambio di copia in corso, attesa di Semantic, ACK e indici v2/v3",
    "RETURN": "ritorno alla copia precedente da confermare",
    "REJECTED": "copia rifiutata, attesa di una nuova versione",
    "REFUSED": "Semantic ha rifiutato la nuova copia, copia precedente ripristinata",
    "READINESS": "Semantic non pronto dopo il riavvio",
    "VERIFY": "pubblicazione, conferma di Onboarding o indici non verificati",
}


def mirror_status(root, delivery):
    # Also runs in the isolated copy installed by D-229. No application imports.
    path = root/"ontopia-updates/release.json"
    if path.resolve() != path or path.stat().st_size > 16384:
        raise ValueError
    row = json.loads(path.read_bytes())
    active = row["active"]
    pin, commit = active["manifestSha256"], active["commit"]
    binding = json.dumps(delivery, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if (row["binding"] != hashlib.sha256(binding.encode()).hexdigest()
            or not re.fullmatch("[0-9a-f]{64}", pin) or not re.fullmatch("[0-9a-f]{40}", commit)):
        raise ValueError
    folder = root/"ontopia" if pin == delivery["policy"]["manifestSha256"] else path.parent
    manifest = folder/pin/"manifest.json"
    if (manifest.resolve() != manifest or not manifest.is_file()
            or hashlib.sha256(manifest.read_bytes()).hexdigest() != pin):
        raise ValueError

    def date(value):
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")

    reason = MIRROR_REASONS[row["reason"]]
    ok = row["state"] == CURRENT and row["reason"] == "OK"
    if row["candidate"] and ok:
        reason, ok = MIRROR_REASONS["SEMANTIC"], False
    if not ok:
        reason += " dal " + date(row["since"])
    if row["next"] + 3700 < clock()[0]:
        reason, ok = reason + ", tentativo scaduto, verificare il timer e il disco", False
    rejected = row.get("rejected")
    if rejected and re.fullmatch("[0-9a-f]{40}", rejected["commit"]):
        reason += ", versione rifiutata " + rejected["commit"] + " per " + (
            "rifiuto di Semantic, ripristino in corso" if row["reason"] == "RETURN"
            else MIRROR_REASONS[rejected["cause"]])
        ok = False
    confirmed = row["candidate"]
    label = "ultima copia confermata" if confirmed else "copia"
    when = "confermata il" if confirmed else "attiva dal"
    return ok, (f"{label} {commit} ({pin}), {when} {date(active['installed'])}, "
                f"ultimo controllo {date(row['at'])}, prossimo tentativo dal {date(row['next'])}, {reason}")


def status_rows(folder, pin):
    try:
        raw = (folder/"d213.json").read_bytes()
    except BlockingIOError:
        yield "IAM", False, "distinta temporaneamente occupata", "BUSY"
        return
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError
    batch = json.loads(raw)
    delivery = batch.get("ontopia", {})
    if "weekly" in delivery.get("policy", {}):
        try:
            ok, detail = mirror_status(Path(delivery["snapshot"]).parent.parent, delivery)
        except BlockingIOError:
            yield "OntoPiA", False, "lettura temporaneamente occupata", "BUSY"
        except Exception:
            yield "OntoPiA", False, "ricevuta non disponibile", None
        else:
            yield "OntoPiA", ok, detail, None
    for name, expected in sorted(batch["access"]["files"].items()):
        if not name.startswith("tokens-") or not name.endswith(".json"):
            continue
        try:
            data = (folder/name).read_bytes()
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError
            yield from summaries(json.loads(data), name, with_state=True)
        except BlockingIOError:
            yield name[7:-5], False, "lettura temporaneamente occupata", "BUSY"


def status(folder, pin):
    # Atomic snapshots, never acquire the worker lock. One bounded wait
    # for the whole installation, even when several scopes renew together.
    transient = (REQUESTING, WAITING, "BUSY")
    for attempt in range(9):
        rows = list(status_rows(folder, pin))
        failed = any(not ok and state not in transient for _, ok, _, state in rows)
        pending = any(state in transient for _, _, _, state in rows)
        if failed or not pending or attempt == 8:
            break
        if not attempt:
            print("Attesa breve · rinnovo in corso o lettura occupata", flush=True)
        time.sleep(.25)
    for title, ok, detail, state in rows:
        label = "Rinnovo" if ok else "ATTESA rinnovo" if state in transient else "AVVISO rinnovo"
        print(label, title, detail)
    return 1 if failed else 75 if pending else 0


if __name__ == "__main__":
    try:
        sys.exit(status(Path(sys.argv[1]), sys.argv[2]))
    except Exception:
        sys.exit("Rinnovi IAM non verificabili, controllare la distinta")
