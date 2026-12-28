"""Un solo giornale per installazione. Ogni effetto segue un'intenzione durevole."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cert_autorenew import settings, authority
from tools.cert_autorenew.adapters import Internal, Delegate, save
from tools.cert_autorenew.identity import validate
from tools.site_profile import expiry

OK, DUE, ISSUED, LIVE = "in regola", "da rinnovare", "emesso", "pubblicato"
VERIFIED, DONE, RETURN, WAIT = "verificato", "concluso", "in ritorno", "in attesa"


def wait(tx, now, delays):
    failures = tx.get("failures", 0)
    tx.update(resume=tx["phase"], phase=WAIT, failures=failures+1,
              retry=now+60*delays[min(failures, len(delays)-1)])


def transition(tx, adapter, checkpoint, now, delays, *, publish_only=False):
    """Continue through durable boundaries. A failed write must never advance the journal."""
    if tx["phase"] == WAIT:
        if now < tx["retry"]:
            return
        tx["phase"] = tx.pop("resume")
        tx.pop("retry", None)
    while tx["phase"] != DONE:
        phase = tx["phase"]
        try:
            if phase in (ISSUED, LIVE) and tx.get("new") and isinstance(adapter, Internal):
                if adapter.refresh_expired():
                    tx["phase"] = ISSUED
                    checkpoint()
                    continue
            if phase == DUE:
                adapter.issue()
                tx["phase"] = ISSUED
            elif phase == ISSUED:
                adapter.publish()
                tx["phase"] = LIVE
            elif phase == LIVE:
                if publish_only:
                    return  # Bootstrap: clients can start only after all pairs are mounted.
                adapter.verify()
                tx["phase"] = VERIFIED
            elif phase == RETURN:
                if not adapter.valid_old():
                    tx["phase"] = ISSUED
                    raise OSError("Predecessore scaduto")
                adapter.publish(True)
                adapter.verify(True)
                tx.update(phase=VERIFIED, result="RITORNO")
            elif phase == VERIFIED:
                tx.update(phase=DONE, result=tx.get("result", "RINNOVATO"))
            else:
                raise ValueError("Stato imprevisto")
        except Exception as exc:
            print(f"{tx['role']} {phase}, ripresa automatica ({type(exc).__name__})", flush=True)
            if phase == LIVE and isinstance(adapter, Internal):
                try:
                    valid = adapter.valid_old()
                except Exception:
                    valid = False
                if valid:
                    tx["phase"] = RETURN
                    checkpoint()
                    continue
            elif phase == LIVE:
                tx["phase"] = ISSUED
            wait(tx, now, delays)
        checkpoint()
        if tx["phase"] == WAIT:
            return


def view(table, config):
    return dict(inventory=table["inventory"], rows=table["rows"], thresholds={k: v["alerts"] for k, v in config.items()},
                certificates={k: v for k, v in table["rows"].items() if "certificate" in v})


ADAPTERS = {"internal": Internal, "storage": Delegate, "r3": Delegate}


def cycle(table, directory, request=None, returning=False, now=None, initial=False):
    renew_ca = request in ("storage-ca", "r3-ca")
    request = {"storage-ca": "storage", "r3-ca": "r3-provider", "r3-southbound": "r3-provider"}.get(request, request)
    now = time.time() if now is None else now
    path = directory/"giornale.json"
    try:
        log = json.loads(expiry.read(path))
    except FileNotFoundError:
        log = dict(last=0, items={})
    if now < log["last"]:
        print("Orologio arretrato, in attesa", flush=True)
        return 75
    rows, inv = table["rows"], table["inventory"]
    source = inv.get("certificateSettings")
    status = None
    local = Path(inv["root"])/"certificate-settings.json"
    if source:
        cache = directory/local.name
        config, raw = settings.read(rows, cache, log.get("settings"))
        status = WAIT

        def fetch():
            return settings.download(source["host"], Path(inv["root"])/"ca.pem",
                                     lambda: expiry.read(Path(source["token"])).decode("ascii").strip(),
                                     source["address"])

        def publish(obj):
            nonlocal status
            save(cache, obj)
            status = "ok"

        config, raw = settings.read(rows, cache, raw, fetch, publish)
    else:
        config, raw = settings.read(rows, local, log.get("settings"))
    changed = log.get("settings") != raw
    log.update(settings=raw, last=now)
    items = log["items"]
    for removed in list(items.keys() - rows.keys()):
        if items[removed]["phase"] not in (DONE, OK):
            raise ValueError("Ritiro durante un rinnovo incompleto")
        del items[removed]
    outcomes = {}
    dirty = changed or not (directory/"scadenze.json").exists()
    if source:
        try:
            dirty |= (log.get("download") != status or
                      (Path(source["report"])/"scadenze.json").stat().st_mtime_ns <
                      (directory/"scadenze.json").stat().st_mtime_ns)
        except OSError:
            dirty = True
        log["download"] = status
    def checkpoint():
        save(path, log)
    # Resume interrupted publication before starting another operation.
    def interrupted(role):
        return items.get(role, {}).get("phase", OK) not in (DONE, OK, WAIT)

    ca = items.get("ca", {})
    if rows.get("ca", {}).get("adapter") == "authority":
        cfg = config["ca"]
        active = ca.get("phase", OK) not in (DONE, OK)
        busy = any(k != "ca" and v["phase"] not in (OK, DONE) and
                   rows[k]["adapter"] in ("internal", "storage") for k,v in items.items())
        if request == "ca" and returning and not active:
            raise ValueError("Nessuna autorità in passaggio")
        if not active and not busy and request in (None, "ca") and (
                request or changed or ca.get("slot") != settings.slot(now, cfg) or ca.get("due")):
            try:
                start = authority.begin(table, directory, log, config, now, bool(request))
            except Exception:
                start = {"due": True}
                outcomes["ca"] = expiry.UNKNOWN
            dirty = True
            if start and "phase" in start:
                ca = items["ca"] = start
                active = True
                checkpoint()
            else:
                ca.update(slot=settings.slot(now, cfg), phase=ca.get("phase", OK), due=bool(start))
                items["ca"] = ca
        if active and not busy:
            authority.advance(table, directory, log, config, checkpoint, now, returning and request == "ca")
            dirty = True
            if ca["phase"] == DONE:
                outcomes["ca"] = ca["result"]
        if request == "ca" and busy:
            return 75
        inv = dict(inv, caSha256=authority.active_pin(log, inv))
    for role in sorted(rows, key=lambda k: not interrupted(k)):
        row = rows[role]
        state = items.setdefault(role, dict(phase=OK))
        cfg = config[role]
        slot = settings.slot(now, cfg)
        if role in ("r3-southbound", "storage-ca", "r3-ca", "ca"):
            continue
        phase = ca.get("resume", ca.get("phase", OK))
        before_switch = phase in (authority.CREATE, authority.TRUST, authority.SWITCH)
        # A waiting child owns only its own destination. Other due rows can
        # use the active issuer, without advancing the authority cursor.
        available = (before_switch or phase in (OK, DONE, authority.HOLD)
                     or phase == authority.ISSUE and role != ca.get("child", {}).get("role")
                     or row["adapter"] == "internal" and phase in (
                         authority.REPAIR, authority.REMOVE, authority.FINISH))
        if not available and row["adapter"] in ("internal", "storage") and state["phase"] in (OK, DONE):
            if request == role:
                return 75
            continue
        if request and request != role:
            if interrupted(role) and not (state.get("initial") and state["phase"] == LIVE):
                return 75
            continue
        active = state["phase"] not in (DONE, OK)
        if active and state["binding"] != hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest():
            raise ValueError("Riga cambiata durante un rinnovo")
        if initial and active and not state["initial"]:
            raise ValueError("Rinnovo ordinario in corso")
        if initial and not active and state["phase"] == DONE:
            raise ValueError("Prima emissione gia completata")
        if request and active and returning:
            if row["adapter"] != "internal" or state.get("resume", state["phase"]) not in (LIVE, ISSUED, RETURN):
                raise ValueError("Ritorno non disponibile in questa fase")
            if not Internal(directory, role, row, inv, state).valid_old():
                raise ValueError("Predecessore scaduto")
            state["phase"] = RETURN
        if not active:
            if not returning and now < state.get("retry", 0):
                continue
            if returning:
                if row["adapter"] != "internal" or state.get("result") != "RINNOVATO":
                    raise ValueError("Nessun predecessore disponibile")
                if not Internal(directory, role, row, inv, state).valid_old():
                    raise ValueError("Predecessore scaduto")
                state["phase"] = RETURN
            else:
                if (not request and not changed and slot == state.get("slot") and not state.get("due")
                        and state.get("caPhase") != "overlap"):
                    continue
                dirty = True
                state.update(slot=slot)
                if row["adapter"] == "watch":
                    continue
                if row["adapter"] == "internal" and not request:
                    try:
                        leaf = Path(row["certificate"])
                        end, = expiry.dates(leaf)
                        validate(row, leaf, expired=end <= now)
                        state["due"] = end-now <= cfg["advance"]*86400
                    except Exception:
                        state.update(due=True)
                        outcomes[role] = expiry.UNKNOWN
                        continue
                    if not state["due"]:
                        continue
                if initial and any(Path(f["path"]).exists() for f in row["files"]):
                    raise ValueError("Destinazione gia presente")
                if not initial and not settings.allowed(now, cfg):
                    state.update(due=True)
                    if request:
                        print("Fuori finestra, in attesa")
                    continue
                binding = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
                days = cfg["days"]
                if before_switch and row["adapter"] == "internal":
                    # Never enqueue a job which the active key cannot sign.
                    if "oldEnd" not in ca:
                        ca["oldEnd"], = expiry.dates(directory/"previous.pem", file_pin=ca["old"])
                    days = min(days, int((ca["oldEnd"]-now-1)//authority.DAY))
                    if days < 14 or (not request and now + days*authority.DAY <= end):
                        # Reconsider after the switch. Reissuing every tick with
                        # less remaining validity would only shorten coverage.
                        state.update(due=True)
                        continue
                state = items[role] = dict(role=role, phase=DUE, slot=slot, days=days, initial=initial,
                                           failures=state.get("failures", 0),
                                           binding=binding, renewCA=renew_ca,
                                           advance=cfg["advance"], attempt=os.urandom(32).hex(), force=bool(request))
        if row["adapter"] == "internal" and before_switch and inv["caSha256"] == ca.get("dual"):
            state.update(signer=ca["old"], priorSigner=True)
        if row["adapter"] == "internal" and "signer" in log and inv["caSha256"] != log["signer"]:
            if returning:
                raise ValueError("Ritorno gestito dal passaggio CA")
            state["signer"] = log["signer"]
            if phase == authority.ISSUE and role not in ca["completed"]:
                state["rollover"] = True
        if row["adapter"] in ("storage", "r3") and row.get("authority") in config:
            parent = config[row["authority"]]
            if "overlapDays" in parent:
                state.setdefault("authority", {k: parent[k] for k in ("days", "advance", "overlapDays")})
                state.setdefault("sitePin", inv.get("caSha256"))
        if state["phase"] == WAIT and now < state["retry"]:
            continue
        if (state.get("resume", state["phase"]) == DUE and not state.get("initial")
                and not settings.allowed(now, cfg)):
            continue
        dirty = True
        checkpoint()
        adapter = ADAPTERS[row["adapter"]]
        def record():
            # A committed ordinary renewal and the admission of its new live
            # hashes for CA rollback must survive (or fail) together.
            if row["adapter"] == "internal" and state["phase"] == DONE and state["result"] == "RINNOVATO":
                if before_switch:
                    end, = expiry.dates(Path(row["certificate"]))
                    ca["latest"] = max(ca["latest"], end)
                elif phase == authority.ISSUE and role not in ca["completed"]:
                    ca["completed"][role] = dict(state)
                elif phase in (authority.HOLD, authority.ISSUE) and role in ca["completed"]:
                    original = ca["completed"][role]
                    original["hashes"][1] = state["hashes"][1]
                    original["new"] = state["new"]
            checkpoint()

        transition(state, adapter(directory, role, row, inv, state), record, now, cfg["retryMinutes"],
                   publish_only=initial)
        if initial and state["phase"] == LIVE:
            return 75
        if state["phase"] == WAIT:
            outcomes[role] = WAIT
        else:
            if state["result"] == "RITORNO" and not returning:
                delays = cfg["retryMinutes"]
                failures = state.get("failures", 0)
                state.update(failures=failures+1, due=True, retry=now+60*delays[min(failures, len(delays)-1)])
                print(f"{role} ritorno verificato, nuovo tentativo in attesa", flush=True)
            else:
                state.pop("retry", None)
                state.pop("failures", None)
            if state["result"] != "OK":
                outcomes[role] = state["result"]
    pending = (status == WAIT or ca.get("phase", OK) not in (OK, DONE) or ca.get("due") or
               any(t["phase"] == WAIT or t.get("retry", 0) > now or t.get("caPhase") == "overlap"
                   for t in items.values()))
    if not dirty:
        return 75 if pending else 0
    checkpoint()
    profile = view(dict(table, inventory=inv), config)
    profile["phases"] = {k: WAIT if v.get("retry", 0) > now else DUE if v.get("due") else v["phase"]
                         for k, v in items.items()}
    for group, member in (("storage", "storage-ca"), ("r3-provider", "r3-southbound"), ("r3-provider", "r3-ca")):
        if group in items:
            profile["phases"][member] = items[group]["phase"]
    if source:
        profile["settings"] = status
    result = expiry.monitor(profile, directory, outcomes)
    return 75 if result or pending or (request and items[request].get("due")) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Gestione dei certificati OUF")
    parser.add_argument("table", type=Path)
    parser.add_argument("sha256")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("stato", "controlla", "rinnova", "ritorna", "spiega"):
        cmd = sub.add_parser(action)
        if action in ("rinnova", "ritorna"):
            cmd.add_argument("--riga", required=True)
            cmd.add_argument("--prova", action="store_true")
        if action == "rinnova":
            cmd.add_argument("--iniziale", action="store_true")
        if action == "spiega":
            cmd.add_argument("riga")
    args = parser.parse_args(argv)
    os.umask(0o077)
    data = expiry.read(args.table)
    if hashlib.sha256(data).hexdigest() != args.sha256:
        raise ValueError("Tabella diversa dalla distinta")
    table = json.loads(data)
    if table["schema"] != "ouf.certificates.v1":
        raise ValueError("Versione tabella non valida")
    root = Path("/var/lib")/("ouf-"+table["inventory"]["generation"]+"-tls")
    role = getattr(args, "riga", None)
    if role is not None:
        if role not in table["rows"]:
            raise ValueError("Riga assente dalla tabella")
        row = table["rows"][role]
        if args.action == "spiega" or args.prova:
            print(json.dumps(row, indent=2, ensure_ascii=False))
            return 0
        if row["adapter"] == "watch":
            raise ValueError("Riga di sola sorveglianza")
        if getattr(args, "iniziale", False) and row["adapter"] != "internal":
            raise ValueError("Prima emissione gestita dal custode")
    if args.action == "stato":
        print(expiry.read(root/"scadenze.json").decode())
        return expiry.summary(root/"scadenze.json", time.time())
    import fcntl
    root.mkdir(mode=0o700, exist_ok=True)
    if root.resolve() != root or root.stat().st_uid or root.stat().st_mode & 0o077:
        raise ValueError("Custodia del giornale non valida")
    with (root/"lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return cycle(table, root, role, args.action == "ritorna", initial=getattr(args, "iniziale", False))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError) as error:
        print(str(error), file=sys.stderr)
        sys.exit(2)
    except OSError:
        print("Risorsa indisponibile, ripresa al prossimo controllo", file=sys.stderr)
        sys.exit(75)
