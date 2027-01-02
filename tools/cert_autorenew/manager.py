"""Un solo giornale per installazione. Ogni effetto segue un'intenzione durevole."""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cert_autorenew import model, flow
from tools.cert_autorenew import authority
from tools.cert_autorenew.adapters import Internal, Delegate, save
from tools.cert_autorenew.identity import validate
from tools.site_profile import expiry
OK, DUE, ISSUED, LIVE = "in regola", model.PRODUCE, model.DELIVER, model.ACK
VERIFIED, DONE, RETURN, WAIT = model.DONE, "concluso", model.RETURN, "in attesa"



def wait(tx, now, delays):
    failures = tx.get("failures", 0)
    tx.update(resume=tx["phase"], phase=WAIT, failures=failures+1,
              retry=model.retry(failures, now, delays))


def deferred(tx, now):
    # Older workers discarded the reason and scheduled a 15-minute delay
    # even after a successful restart. Re-observe that published pair once.
    legacy = tx.get("initial") and tx.get("resume") == LIVE and tx.get("reason") == "MissingAck"
    return tx["phase"] == WAIT and now < tx["retry"] and not legacy


def transition(tx, adapter, checkpoint, now, delays, *, publish_only=False):
    if tx["phase"] == DONE:
        return
    tx.setdefault("since", now)
    tx.pop("blocked", None)
    if tx["phase"] == WAIT:
        if deferred(tx, now):
            return
        tx["phase"] = tx.pop("resume")
        tx.pop("retry", None)
        # Publication can stop here without another effect. Readers of the journal need the reopened phase.
        checkpoint()
    internal = isinstance(adapter, Internal)

    def publish():
        if internal and "old" not in tx:
            adapter.capture()
            checkpoint()
        adapter.publish()

    def confirm():
        # Only the authenticated, explicit NegativeAck can authorize rollback.
        adapter.verify()

    def valid():
        return internal and adapter.valid_old()

    effects = {DUE: adapter.issue, ISSUED: publish, LIVE: confirm,
               RETURN: lambda: adapter.publish(True), model.BACK: lambda: adapter.verify(True)}
    try:
        if tx["phase"] in (RETURN, model.BACK) and not valid():
            flow.move(tx, model.maintenance(tx["phase"], previous_expired=True))
            checkpoint()
        if internal and tx["phase"] in (ISSUED, LIVE) and tx.get("new") and adapter.refresh_expired():
            flow.move(tx, ISSUED)
            checkpoint()
        flow.drive(tx, effects, checkpoint, authority=False, can_return=valid, publish_only=publish_only)
    except Exception as exc:
        tx["reason"] = flow.report(tx["role"], exc)
        if isinstance(exc, flow.Blocked):
            tx["blocked"] = True
            tx.pop("retry", None)
            checkpoint()
            return
        if tx["phase"] == LIVE and not internal:
            flow.move(tx, ISSUED)  # Ask the owner for a new receipt on retry.
        # A site sweep may have started minutes before the owner returned.
        wait(tx, exc.failed_at if isinstance(exc, flow.StorageError) else now, delays)
        if isinstance(exc, flow.Pending):
            tx["retry"] = now + 3
        checkpoint()
        return
    if tx["phase"] in model.TERMINAL:
        tx.pop("reason", None)
        result = "RITORNO" if tx["phase"] == model.RETURNED else tx.get("result", "RINNOVATO")
        tx.update(phase=DONE, result=result)
        checkpoint()


def view(table, config):
    return dict(inventory=table["inventory"], rows=table["rows"], thresholds={k: v["alerts"] for k, v in config.items()},
                certificates={k: v for k, v in table["rows"].items() if "certificate" in v})


ADAPTERS = {"internal": Internal, "storage": Delegate, "r3": Delegate}


def cycle(table, directory, request=None, returning=False, now=None, initial=False,
          *, internal=None, monitor=None, defer_probes=False):
    # Optional inventories can own their issuer and observations without
    # registering global adapters or introducing dependencies on the main site.
    internal = internal or ADAPTERS["internal"]
    renew_ca = request in ("storage-ca", "r3-ca")
    request = {"storage-ca": "storage", "r3-ca": "r3-provider", "r3-southbound": "r3-provider"}.get(request, request)
    now = time.time() if now is None else now
    path = directory/"giornale.json"
    try:
        log = json.loads(expiry.read(path))
    except FileNotFoundError:
        log = dict(last=0, items={})
    corrected = now < log["last"]
    clock = directory/"orologio.json"
    if corrected:
        # Keep the original journal intact until a second advancing local
        # sample confirms the correction. No network time source is assumed.
        try:
            sample = json.loads(expiry.read(clock))
        except FileNotFoundError:
            sample = {}
        if sample.get("last") != log["last"] or sample["now"] >= now:
            save(clock, dict(last=log["last"], now=now))
            print("Orologio arretrato, attendo una seconda lettura", flush=True)
            return 75
        for item in log["items"].values():
            model.rebase(item, now)
            item.pop("slot", None)
        ca = log["items"].get("ca", {})
        if "until" in ca and "overlapDays" in ca:
            ca["until"] = authority.deadline(now, ca["overlapDays"], ca["latest"])
        print("Ora corretta, attese ricalcolate", flush=True)
    clock.unlink(missing_ok=True)
    rows, inv = table["rows"], table["inventory"]
    from tools.cert_autorenew import settings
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
    blocked = []  # One faulty row never stops the renewal of the others.
    dirty = corrected or changed or not (directory/"scadenze.json").exists()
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
        if request == "ca" and returning and not active:
            raise ValueError("Nessuna autorità in passaggio")
        if not active and request in (None, "ca") and (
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
        if active:
            authority.advance(table, directory, log, config, checkpoint, now, returning and request == "ca")
            if ca.get("blocked"):
                blocked.append("ca")
                outcomes["ca"] = expiry.UNKNOWN
            dirty = True
            if ca["phase"] == DONE:
                outcomes["ca"] = ca["result"]
        inv = dict(inv, caSha256=authority.active_pin(log, inv))
    for role in sorted(rows, key=lambda k: not interrupted(k)):
        row = rows[role]
        state = items.setdefault(role, dict(phase=OK))
        cfg = config[role]
        slot = settings.slot(now, cfg)
        if role in ("r3-southbound", "storage-ca", "r3-ca", "ca"):
            continue
        phase = ca.get("phase", OK)
        if returning and role == request and state.get("rollover"):
            raise ValueError("Ritorno gestito dal passaggio CA")
        # forwardOnly bars rollback. Before the first switch the old
        # issuer is still trusted for ordinary renewals during dual staging.
        previous = (row["adapter"] == "internal"
                    and model.ordinary_days(phase, now, ca.get("oldEnd", 0), cfg["days"],
                                            switched=ca.get("switched"), sealed=ca.get("sealed")))
        if previous and authority.future(directory/"previous.pem", now):
            previous = 0
        if row["adapter"] == "internal" and phase not in (OK, DONE, authority.HOLD) and not previous:
            continue
        if request and request != role:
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
            if not internal(directory, role, row, inv, state).valid_old():
                raise ValueError("Predecessore scaduto")
            state["phase"] = RETURN
        if not active:
            if not returning and now < state.get("retry", 0):
                continue
            if returning:
                if row["adapter"] != "internal" or state.get("result") != "RINNOVATO":
                    raise ValueError("Nessun predecessore disponibile")
                if not internal(directory, role, row, inv, state).valid_old():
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
                state = items[role] = dict(role=role, phase=DUE, slot=slot, days=days, initial=initial,
                                           failures=state.get("failures", 0),
                                           binding=binding, renewCA=renew_ca,
                                           advance=cfg["advance"], attempt=os.urandom(32).hex(), force=bool(request))
        if previous:
            state.update(signer=ca["old"], previousSigner=True,
                         days=min(state["days"], previous))
        elif row["adapter"] == "internal" and phase == authority.HOLD:
            state["signer"] = ca["new"]
        if row["adapter"] in ("storage", "r3") and row.get("authority") in config:
            parent = config[row["authority"]]
            if "overlapDays" in parent:
                state.setdefault("authority", {k: parent[k] for k in ("days", "advance", "overlapDays")})
                state["sitePin"] = inv.get("caSha256")
                state["retryMinutes"] = cfg["retryMinutes"]
                if row["adapter"] == "storage":
                    # The site and storage edit the same JVM stores. Keep
                    # refreshing leaves while a trust reload is outstanding.
                    state["deferRetirement"] = phase in (model.TRUST, model.DUAL, model.REMOVE,
                                                        model.SINGLE, model.UNDO, model.OLD)
        if deferred(state, now):
            continue
        if (state.get("resume", state["phase"]) == DUE and not state.get("initial")
                and not settings.allowed(now, cfg)):
            continue
        dirty = True
        checkpoint()
        adapter = internal if row["adapter"] == "internal" else ADAPTERS[row["adapter"]]
        if previous and not ca.get("paused"):
            # Only the custodian handles private keys. Journal intent before
            # switching the systemd issuer credential, including lost replies.
            ca["paused"] = True
            checkpoint()
            authority.custody(directory, ca, "pause")
            log["signer"] = ca["old"]
            checkpoint()
        def record():
            if row["adapter"] == "internal" and phase == authority.HOLD and state.get("new"):
                original = ca["completed"][role]
                if state["phase"] == DONE and state["result"] == "RINNOVATO":
                    original["hashes"][1] = state["hashes"][1]
                    original.update(new=state["new"], attempt=state["attempt"])
            checkpoint()
        transition(state, adapter(directory, role, row, inv, state), record, now, cfg["retryMinutes"],
                   publish_only=initial or defer_probes)
        if state.get("blocked"):
            blocked.append(role)
            outcomes[role] = expiry.UNKNOWN
            continue
        if initial and state["phase"] == LIVE:
            return 75
        if defer_probes and state["phase"] == LIVE:
            continue
        if state["phase"] == WAIT:
            outcomes[role] = WAIT
        else:
            if state["result"] == "RITORNO" and not returning:
                delays = cfg["retryMinutes"]
                failures = state.get("failures", 0)
                state.update(failures=failures+1, due=True, retry=model.retry(failures, now, delays))
                print(f"{role} ritorno verificato, nuovo tentativo in attesa", flush=True)
            else:
                state.pop("retry", None)
                state.pop("failures", None)
            if state["result"] != "OK":
                outcomes[role] = state["result"]
    pending = (status == WAIT or ca.get("phase", OK) not in (OK, DONE) or ca.get("due") or
               any(t["phase"] == WAIT or t.get("retry", 0) > now or t.get("caPhase") == "overlap"
                   for t in items.values()))
    # A new authorization observation or revocation is independent of TLS changes.
    if not dirty and "policy" not in inv:
        return 75 if pending else 0
    checkpoint()
    profile = view(dict(table, inventory=inv), config)
    profile["phases"] = {k: WAIT if v.get("retry", 0) > now else DUE if v.get("due") else v["phase"]
                         for k, v in items.items()}
    for group, member in (("storage", "storage-ca"), ("r3-provider", "r3-southbound"), ("r3-provider", "r3-ca")):
        if group in items:
            profile["phases"][member] = items[group]["phase"]
    profile["pending"] = {k: {field: v[field] for field in ("since", "reason", "retry", "waiting", "blocked") if field in v}
                          for k, v in items.items() if v["phase"] not in (OK, DONE)}
    for role, detail in ca.get("waiting", {}).items():
        if role in rows:
            profile["phases"][role] = WAIT
            profile["pending"][role] = detail
    if source:
        profile["settings"] = status
    result = (monitor or expiry.monitor)(profile, directory, outcomes)
    if blocked:
        return 2  # The timer observes these rows again. No manual reset.
    return 75 if result or pending or (request and items[request].get("due")) else 0


@contextmanager
def renewal_locks(root):
    import fcntl
    from tools.platform_restart.identity import maintenance_lock
    with maintenance_lock(), (root/"lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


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
        return expiry.summary(root/"scadenze.json", time.time(), table["rows"],
                              site=Path(table["inventory"]["root"]))
    root.mkdir(mode=0o700, exist_ok=True)
    if root.resolve() != root or root.stat().st_uid or root.stat().st_mode & 0o077:
        raise ValueError("Custodia del giornale non valida")
    from tools.platform_restart.identity import reserve
    with ExitStack() as stack:
        reserve(lambda: stack.enter_context(renewal_locks(root)), wait=args.action in ("rinnova", "ritorna"))
        return cycle(table, root, role, args.action == "ritorna", initial=getattr(args, "iniziale", False))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        from scripts.a5 import diagnostics
        wait = isinstance(error, OSError) or diagnostics.transient(error)
        print(diagnostics.stop("certificati", error, wait=wait), file=sys.stderr)
        sys.exit(75 if wait else 2)
