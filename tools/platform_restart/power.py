"""D-228. Operator entry points and durable state around platform_restart."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

from ..module_release import messages
from .docker import GateHeld
from .power_boot import SUPERVISOR, publish, secure_next_boot
from .power_engine import InventoryDocker, PowerController, check_exit, frame, volatile, role
from .power_r3 import DOCKER, ROOT, SYSTEMCTL, Provider, checked, command, daemon
from .power_units import SystemUnits, runner
from .profile import Held, canonical, custody, integer, private_dir, require, sha, unique

STATE = Path("/var/lib/ouf-power")
CONFIG = ROOT / "ops/vps/ouf-power.json"


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def poweroff(docker, provider, directory):
    require(command(["/usr/bin/sync"], 120).returncode == 0, "Sincronizzazione del disco fallita")

    def request():
        require(command([SYSTEMCTL, "--no-ask-password", "poweroff"], 30).returncode == 0,
                "systemd ha rifiutato lo spegnimento")

    secure_next_boot(provider, docker, directory, poweroff=request)


class Cycle:
    def __init__(self, directory, cfg, docker, provider, boot, say, *, clock=time.monotonic, sleep=time.sleep,
                 system=None):
        self.directory, self.cfg, self.docker, self.provider = directory, cfg, docker, provider
        self.boot, self.say, self.clock, self.sleep = boot, say, clock, sleep
        self.journal = directory / "stato.json"
        self.state = {}
        self.photo = []
        self.system = system if system is not None else SystemUnits()
        self.units = {}
        self.missing = []
        self.blocked = {}
        self.renamed = set()
        self.automatic = False
        self.dry = False

    def save(self):
        if not self.dry:
            publish(self.journal, canonical(self.state) + b"\n")

    def load(self):
        self.state = read(self.journal) if self.journal.exists() else {}
        if self.state:
            require(self.state["phase"] in ("stopping", "off", "starting", "on")
                    and re.fullmatch("[0-9a-f]{32}", self.state["id"]), "Stato non valido")
            raw = (self.directory / (self.state["id"] + ".json")).read_bytes()
            require(sha(raw) == self.state["hash"], "Fotografia cambiata")
            snapshot = json.loads(raw, object_pairs_hook=unique)
            if isinstance(snapshot, list):  # D-228 before systemd inventory
                self.photo = snapshot
                for item in self.photo:
                    for endpoint in item["networks"].values():
                        endpoint.pop("aliases", None)
            else:
                self.photo, self.units = snapshot["containers"], snapshot["units"]
            require(self.photo, "Fotografia vuota")
            # The journal can already have the new config hash while the immutable photo is older.
            for item in self.photo:
                item["order"] = role(item, self.cfg)[0]
            self.photo.sort(key=lambda s: (s["order"], s["name"]))
            if self.state["config"] != sha(canonical(self.cfg)):
                self.state["config"] = sha(canonical(self.cfg))
                self.say("Configurazione aggiornata, ordine ricalcolato sulla stessa fotografia")

    def capture(self, rows, units):
        require(rows, "Nessun container acceso, non sostituisco la fotografia")
        self.photo = sorted((frame(r, self.cfg) for r in rows), key=lambda s: (s["order"], s["name"]))
        require(len(self.peers) in (0, 2), "Coppia R3 incompleta")
        self.units = units
        raw = json.dumps(dict(containers=self.photo, units=units), indent=2, sort_keys=True).encode() + b"\n"
        self.state = dict(id=uuid.uuid4().hex, phase="stopping", hash=sha(raw), config=sha(canonical(self.cfg)),
                          boot=self.boot, starts={}, java={}, since={r["cid"]: r["startedAt"] for r in rows})
        return raw

    @property
    def peers(self):
        return {s["cid"] for s in self.photo if s["order"] < 0}

    def publish_photo(self, raw):
        path = self.directory / self.state["id"]
        publish(path.with_suffix(".json"), raw)
        lines = [f"{s['order']:2} {s['name']} {s['cid']} {s['image']}" for s in self.photo]
        lines.extend(f"{n} {u['active']} {u['enabled']}" for n, u in sorted(self.units.items()))
        publish(path.with_suffix(".txt"), ("\n".join(lines)+"\n").encode())
        self.save()  # Publish the pointer last.
        self.say(f"Fotografia privata {path}.json e .txt")

    def renamed_roles(self, found):
        """Only pair a missing name with a single unambiguous successor for its role."""
        old = {s["name"]: s["order"] for s in self.photo if s["order"] >= 0}
        new = {n: role(r, self.cfg)[0] for n, r in found.items() if n not in old and r["running"]}
        return {name: other for name in old.keys() - found.keys() for other in new
                if old[name] == new[other] and list(old.values()).count(old[name]) == 1
                and list(new.values()).count(old[name]) == 1}

    def refresh(self, units):
        previous = self.state
        old_peers = {s["name"]: s for s in self.photo if s["order"] < 0}
        rows = self.docker.inventory(set(old_peers))
        live = {r["name"]: r for r in rows if r["running"]}
        renamed = self.renamed_roles(live)
        for item in self.photo:
            if item["order"] >= 0:
                require(item["name"] in live or item["name"] in renamed, f"{item['name']} spento o mancante")
        for name, old in self.units.items():
            if old["active"] == "active" and name not in (SUPERVISOR, "ouf-accendi.service"):
                require(units.get(name) == old, f"Unità mancante o cambiata per {name}")
        raw = self.capture(rows, units)
        self.expected = {s["name"]: s for s in self.photo}
        require(all(self.expected.get(n) == s for n, s in old_peers.items()), "Identità R3 cambiata")
        self.state.update(phase="on", seen={r["cid"]: r["startedAt"] for r in rows if r["running"]},
                          runners=[n for n, u in units.items() if runner(n) and u["active"] == "active"])
        if old_peers:
            self.state.update({k: v for k, v in previous.items() if k.startswith("r3-")})
            self.state.setdefault("r3-id", previous["id"])
        if any(r["running"] and r["cid"] in self.peers for r in rows):
            require(self.peers <= {r["cid"] for r in rows if r["running"]}, "Coppia R3 incompleta")
            self.provider.operate("stop", self.peers, self.directory, self.state, self.save, True)
            self.state["r3-kept"] = True
        else:
            require(self.provider.closed(blocked=True) != "QUIESCING", "R3 in chiusura")
        found = {r["name"]: r for r in rows}
        ctl = PowerController(self, found)
        require(ctl.members, "Nessun servizio ordinario acceso")
        with ctl.idle(found):
            plan = ctl.plan("start")
            ctl.processes = {r["name"]: (r["startedAt"], r["pid"]) for r in rows if r["name"] in ctl.members}
            current = self.system.snapshot()
            self.check_runners(current)
            for name, unit in units.items():
                if unit["active"] == "active":
                    require(current.get(name) == unit, f"Unità cambiata per {name}")
            failures = ctl.recheck({s["containerName"]: s for s in plan["steps"]}, {}, {})
            for name, reason in failures.items():
                raise Held(f"{name} ({reason})")
            if self.dry:
                return "PROVA fotografia verificata, nessuna modifica"
            self.publish_photo(raw)
        return "OK fotografia aggiornata, nessun servizio arrestato"

    def verify(self, row):
        require(frame(row, self.cfg) == self.expected.get(row["name"]),
                f"Identità, immagine o collegamenti cambiati per {row['name']}")
        if not row["running"] and check_exit(row):
            self.state.setdefault("forced", {})[row["name"]] = dict(exitCode=row["exitCode"], oom=row["oom"])
        if self.state["phase"] == "stopping" and self.state["boot"] == self.boot:
            require(row["startedAt"] == self.state["since"][row["cid"]], f"Avvio esterno di {row['name']}")

    def inventory(self, *, starting=False):
        rows = self.docker.inventory(set(self.expected))
        found = {r["name"]: r for r in rows}
        if starting:
            self.renamed = set(self.renamed_roles(found).values())
        require(len(found) == len(rows) and found.keys() <= self.expected.keys() | self.renamed,
                "Container mancante o estraneo acceso, inventario diverso dalla fotografia")
        for name in self.renamed:
            found.pop(name, None)
        for name, item in self.expected.items():
            row = found.get(name)
            if starting and item["order"] >= 0 and (not row or row["cid"] != item["cid"]):
                require(not row or role(row, self.cfg)[0] == item["order"], f"Ruolo cambiato per {name}")
                self.blocked[name] = ("container assente o CID diverso, verificare il rilascio, ripristinare "
                                      "il servizio e a piattaforma sana eseguire ouf-spegni --fotografa")
                self.say(f"{name} ({self.blocked[name]})")
            if name not in self.blocked:
                require(row, f"Container mancante per {name}")
                self.verify(row)
        return found

    def keep_stopped(self, row):
        # A normal exit after an observed start may be maintenance. An explicit start overrides it.
        if not self.automatic or row["running"] or check_exit(row):
            return False
        cid = row["cid"]
        generation = self.state["starts"].get(cid, {}).get("generation")
        return (self.state.get("seen", {}).get(cid) == row["startedAt"]
                or bool(generation and generation[0] == row["startedAt"]))

    def check_runners(self, units):
        names = sorted(n for n, u in units.items() if runner(n) and u["active"] in ("active", "activating", "reloading"))
        for name in names:
            require(not self.system.busy(name), f"{name} sta eseguendo un lavoro (Runner.Worker)")
        return names

    def stop_runners(self):
        names = self.check_runners(self.system.snapshot())
        for name in names:
            self.say(f"Fermo {name}, limite 60 s")
            self.system.change("stop", name)
        if names:
            require(not self.check_runners(self.system.snapshot()), "Runner ancora acceso")

    def restore_runners(self, units):
        for name, old in self.units.items():
            if runner(name) and old["active"] == "active" and units.get(name, {}).get("active") != "active":
                if (self.automatic and name in self.state.get("runners", [])
                        and units.get(name, {}).get("active") != "failed"):
                    self.say(f"{name} lasciato fermo in questo avvio")
                    continue
                self.say(f"Riavvio {name}, limite 60 s")
                try:
                    self.system.change("start", name)
                except Held as exc:
                    self.say(str(exc) + ". " + messages.describe(str(exc)))  # final observation decides the outcome

    def compare_units(self):
        self.restore_runners(self.system.snapshot())
        deadline = self.clock() + self.cfg["runSeconds"]
        while True:
            current = self.system.snapshot()
            self.state["runners"] = sorted(set(self.state.get("runners", [])) |
                                           {n for n, u in current.items() if runner(n) and u["active"] == "active"})
            self.missing = sorted(name for name, old in self.units.items() if old["active"] == "active"
                                  and (name not in current or current[name]["active"] != "active"
                                       or current[name]["enabled"] != old["enabled"]))
            timers = [n for n in self.missing if n.endswith(".timer")
                      and current.get(n, {}).get("active") != "active"]
            left = deadline - self.clock()
            if not timers or left <= 0:
                return
            self.say(f"Attendo {', '.join(timers)}, restano {left:.0f} s")
            self.sleep(min(5, left))

    def run(self, action, **options):
        self.missing = []
        with ExitStack() as locks:
            outcome = self._run(action, locks, **options)
        if action == "photo":
            return outcome
        forced = sorted(self.state.get("forced", {}))
        note = "; nota sulla chiusura precedente, chiuso di forza: " if action == "start" else ", chiuso di forza: "
        return outcome + (note + ", ".join(forced) if forced else "")

    def next_r3_cycle(self, peers):
        # A reversal after a successful governed start needs a new stop plan.
        # The existing proof is mandatory and operate can only read its receipt.
        require("r3-start" in self.state, "Ricevuta di avvio R3 assente")
        self.provider.operate("start", peers, self.directory, self.state, self.save, True)
        old = self.state.get("r3-id", self.state["id"])
        self.state.setdefault("r3-history", {})[old] = {
            key: self.state.pop(key) for key in ("r3-stop", "r3-start") if key in self.state}
        self.state["r3-id"] = uuid.uuid4().hex

    def _run(self, action, locks, *, dry=False, machine=False, r3=False, automatic=False):
        require(action in ("start", "stop", "photo") and (not machine or action == "stop")
                and (not r3 or action == "start"), "Operazione non valida")
        self.dry, self.automatic = dry, automatic
        self.blocked = {}
        self.renamed = set()
        self.load()
        phase = self.state.get("phase")
        stop = action == "stop"
        require(action != "start" or phase, "Fotografia assente, a piattaforma sana usare ouf-spegni --fotografa")
        units = self.system.snapshot()
        units.pop("ouf-accendi.service", None)
        runners = self.check_runners(units)
        if action == "photo":
            return self.refresh(units)
        reboot = bool(phase and self.state["boot"] != self.boot)
        fresh = stop and (not phase or phase == "on" and not reboot)
        if fresh:
            # Never replace the last complete photograph by a partial crash.
            live = [r for r in self.docker.inventory(set()) if r["running"]]
            names = {r["name"] for r in live}
            fresh = all(s["name"] in names for s in self.photo if s["order"] >= 0)
        if fresh:
            raw = self.capture(live, units)
        elif reboot:
            self.state.update(starts={}, java={}, seen={}, runners=[])
        self.expected = {s["name"]: s for s in self.photo}
        rows = self.inventory(starting=not stop)
        ctl = PowerController(self, rows)
        peers = self.peers
        active = {r["cid"] for r in rows.values() if r["running"]}
        keep_pair = False
        operate = False
        if stop or dry:
            # Exclude dispatch through the last stop, including publication and R3.
            locks.enter_context(ctl.idle(rows))
        if fresh and not dry:
            self.publish_photo(raw)
        self.say(f"{len(self.photo)} container in fotografia, impronta {self.state['hash']}")
        if dry:
            for name in runners if stop else self.units:
                if runner(name) and (stop or self.units[name]["active"] == "active"):
                    self.say(f"Prova, {'fermo' if stop else 'verifico e ripristino'} {name}")
            for label, row in rows.items():
                if row["cid"] in peers:
                    self.say(f"Solo R3 governa {label} {row['cid']}")
        if stop:
            if peers & active and "r3-start" in self.state:
                self.next_r3_cycle(peers)
            if phase != "stopping" or reboot:
                self.state["since"] = {r["cid"]: r["startedAt"] for r in rows.values()}
            self.state.update(phase="stopping", boot=self.boot)
            self.save()
            operate = bool(peers & active or phase == "stopping" and "r3-stop" in self.state)
            try:
                if not dry:
                    self.stop_runners()
                if operate:
                    try:
                        self.provider.operate("stop", peers, self.directory, self.state, self.save, dry)
                    except (KeyboardInterrupt, Held, OSError, ValueError, KeyError):
                        # The native stop may have taken effect before we lost its reply.
                        if not dry and "r3-stop" in self.state:
                            try:
                                secure_next_boot(self.provider, self.docker, self.directory)
                            except (Held, OSError, ValueError, KeyError):
                                self.say("R3 non verificato, non riavviare la macchina")
                        raise
                if not dry:
                    secure_next_boot(self.provider, self.docker, self.directory)
                    self.provider.closed(blocked=True)
                    if operate:
                        rows = self.inventory()
                        require(not any(r["running"] for r in rows.values() if r["cid"] in peers),
                                "R3 ancora acceso")
                elif not operate:
                    self.provider.closed(blocked=True)
                    self.say(secure_next_boot(self.provider, self.docker, self.directory, dry=True))
            except Held:
                if not dry and runners:
                    try:
                        self.restore_runners(self.system.snapshot())
                    except (Held, OSError, ValueError, KeyError):
                        self.say("Ripristino del runner non verificato")
                raise
        else:
            require(not r3 or len(peers) == 2, "R3 non presente nella fotografia")
            if peers & active:
                # The stop may have been interrupted before the native claim.
                # Leave the original pair untouched, never adopt a new process.
                keep_pair = (not reboot and "r3-stop" not in self.state and "r3-start" not in self.state
                             and (phase == "stopping" or self.state.get("r3-kept"))
                             and all(r["startedAt"] == self.state["since"][r["cid"]]
                                     for r in rows.values() if r["cid"] in peers))
                require(peers <= active and (keep_pair or "r3-start" in self.state), "R3 acceso fuori sequenza")
                if not keep_pair:
                    r3 = True  # validate the existing receipt, no new start
            else:
                self.provider.closed(blocked=True)
                if not r3:
                    secured = secure_next_boot(self.provider, self.docker, self.directory, dry=dry, automatic=True)
                    if dry and secured:
                        self.say(secured)
                if r3 and "r3-start" in self.state:
                    self.next_r3_cycle(peers)
            self.state["r3-kept"] = keep_pair
            self.say("R3 già acceso, invariato" if keep_pair else
                     "R3 richiesto dopo la piattaforma" if r3 else "R3 resta fermo")
        if dry:
            levels = ctl.cfg["levels"]
            for level in reversed(levels) if stop else levels:
                item, = level["containers"]
                label = item["containerName"]
                row = rows[label]
                operation = "verifico" if row["running"] != stop else "fermo" if stop else "avvio"
                extra = f" /run × {len(volatile(row))}, {item['readiness']['type']}"
                if "gate" in item:
                    extra += ", cancello USR1"
                self.say(f"Prova, {operation} {label}" + (", cancello verificato" if stop and "gate" in item
                                                        else "" if stop else extra))
            if machine:
                self.say("Prova, dopo zero attivi verificherei g2 e disabiliterei il sorvegliante R3 "
                         "prima di chiedere lo spegnimento della macchina")
            return "PROVA completata, nessuna modifica"
        if not stop:
            self.state.update(phase="starting", boot=self.boot)
            self.state.setdefault("seen", {}).update({r["cid"]: r["startedAt"] for r in rows.values()
                                                       if r["running"]})
            self.state["runners"] = sorted(set(self.state.get("runners", [])) | set(runners))
            self.save()
        plan = ctl.plan(action)
        report = dict(plan=plan, events=[])
        failures = {}
        try:
            if stop:
                ctl.execute(plan, report, False)
            else:
                failures = ctl.start(plan, report)
        except Held as exc:
            code = exc.detail if isinstance(exc, GateHeld) else str(exc)
            raise Held(f"{report.get('container', 'Piattaforma')} non verificato ({code})") from None
        if failures and not (peers & active):
            r3 = False  # no new R3 start on a partial platform
        if not stop and r3 and not keep_pair:
            self.provider.operate("start", peers, self.directory, self.state, self.save, False)
        if stop:
            self.provider.closed(blocked=True)
            if not machine:
                secure_next_boot(self.provider, self.docker, self.directory)
        else:
            self.compare_units()
            if not (r3 or keep_pair):
                self.provider.closed(blocked=True)
                secured = secure_next_boot(self.provider, self.docker, self.directory, automatic=True)
                if secured and SUPERVISOR in self.missing:
                    self.missing.remove(SUPERVISOR)
            elif r3 and not keep_pair:
                ctl.peers = {n: (r["startedAt"], r["pid"]) for n, r in self.inventory().items()
                             if r["cid"] in peers}
            steps = {s["containerName"]: s for s in plan["steps"]}
            failures.update(ctl.recheck(steps, failures, report))
        require(sha((self.directory / (self.state["id"]+".json")).read_bytes()) == self.state["hash"],
                "Fotografia cambiata durante l’operazione")
        final = self.inventory()
        for row in final.values():
            if not stop and row["cid"] not in peers:
                if row["name"] not in failures:
                    ctl.check_process(row)
                else:
                    continue
            expected = not stop and (r3 or keep_pair or row["cid"] not in peers)
            require(row["running"] == expected and (not expected or row["health"] in (None, "healthy")),
                    f"Stato finale inatteso per {row['name']}")
        if not failures:
            self.state["phase"] = "off" if stop else "on"
        self.save()
        if machine:
            if self.state.get("poweroff") == self.boot:
                return "OK spegnimento già richiesto in questo boot, R3 fermo"
            self.say("Zero attivi, sincronizzo il disco (120 s), ricontrollo e chiedo lo spegnimento (30 s)")
            poweroff(self.docker, self.provider, self.directory)
            self.state["poweroff"] = self.boot
            self.save()
            return "OK spegnimento macchina richiesto, R3 fermo"
        if stop:
            return "OK zero attivi, R3 fermo, macchina pronta per lo spegnimento"
        if failures:
            causes = [f"{label} ({reason})" for label, reason in failures.items()]
            causes.extend(self.missing)
            self.missing.extend(failures)
            return "piattaforma accesa in parte, mancano: " + ", ".join(causes)
        if self.missing:
            return "piattaforma accesa, mancano: " + ", ".join(self.missing)
        return "OK piattaforma pronta, R3 " + ("già acceso, invariato" if keep_pair else
                                              "attivo" if r3 else "fermo")


def stopped_on_purpose(directory, boot):
    """An automatic retry must never undo a stop requested in this same boot."""
    path = directory / "stato.json"
    state = read(path) if path.exists() else {}
    return state.get("boot") == boot and state.get("phase") in ("stopping", "off")


def main(action):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    if action == "releases":
        from .register import show
        parser.add_argument("--json", action="store_true", help="stampa il registro in JSON")
        return show(parser.parse_args().json)
    parser.add_argument("--prova", action="store_true")
    if action == "stop":
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument("--macchina", action="store_true")
        mode.add_argument("--fotografa", action="store_true", help="aggiorna la fotografia senza fermare servizi")
    if action == "start":
        parser.add_argument("--con-r3", action="store_true")
        parser.add_argument("--avvio", action="store_true", help="solo per systemd")
    args = parser.parse_args()
    if getattr(args, "fotografa", False):
        action = "photo"
    import fcntl
    start = time.monotonic()

    def say(message):
        print(f"[{time.monotonic()-start:.1f} s] {message}", flush=True)

    try:
        require(os.geteuid() == 0, "Usare sudo")
        os.umask(0o077)
        custody(ROOT, stat.S_ISDIR)
        fd = os.open(ROOT, os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            automatic = getattr(args, "avvio", False)
            if STATE.exists():
                private_dir(STATE)
            if automatic and stopped_on_purpose(STATE, boot):
                say("OK spegnimento chiesto in questo avvio, non riaccendo")
                return 0
            say("Se manca corrente con R3 attivo, la guardia g2 può impedire l’avvio di Docker e di OUF. "
                "Con R3 tenuto spento e messo al sicuro questo caso non si presenta.")
            say("Verifico guard e Docker, massimo 3 letture da 10 s e due pause da 2 s")
            daemon()
            custody(CONFIG)
            cfg = read(CONFIG)
            for key in ("runSeconds", "stopSeconds", "readySeconds"):
                integer(cfg[key], 3600)
            if not args.prova and action != "secure":
                STATE.mkdir(mode=0o700, exist_ok=True)
            if STATE.exists():
                private_dir(STATE)
            docker = InventoryDocker(dict(docker=dict(path=DOCKER, sha256=checked(DOCKER)),
                                          dockerSocket="/run/docker.sock", receipts=str(STATE),
                                          stopTimeoutSeconds=cfg["stopSeconds"], inventoryTimeoutSeconds=120))
            say("Leggo inventario e identità, limite 120 s per inventario")
            provider = Provider(cfg["r3"], say)
            if action == "secure":
                say(secure_next_boot(provider, docker, STATE, dry=args.prova))
                return 0
            cycle = Cycle(STATE, cfg, docker, provider, boot, say)
            outcome = cycle.run(action, dry=args.prova, machine=getattr(args, "macchina", False),
                                r3=getattr(args, "con_r3", False), automatic=automatic)
            say(outcome)
            return 1 if cycle.missing else 0
        finally:
            os.close(fd)
    except BlockingIOError:
        say("FERMO altra operazione in corso sulla piattaforma, attendere il completamento")
    except Held as exc:
        say(f"FERMO {exc}. " + messages.describe(str(exc)))
    except KeyboardInterrupt:
        say("INTERROTTO si può riprendere o invertire il comando")
        return 130
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, re.error) as exc:
        say(f"FERMO impossibile verificare i file locali di Power. Verificare formato e permessi della fotografia e del profilo")
    return 1
