"""D-228. Operator entry points and durable state around platform_restart."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import time
import uuid

from .docker import GateHeld
from .power_boot import RECEIPT, SUPERVISOR, publish, secure_next_boot, supervisor_off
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
            if self.state["config"] != sha(canonical(self.cfg)):
                # An update may reorder roles. Identities stay those of the photograph.
                for item in self.photo:
                    item["order"] = role(item, self.cfg)[0]
                self.photo.sort(key=lambda s: (s["order"], s["name"]))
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

    def verify(self, row):
        require(frame(row, self.cfg) == self.expected.get(row["name"]),
                f"Identità, immagine o collegamenti cambiati per {row['name']}")
        if not row["running"] and check_exit(row):
            self.state.setdefault("forced", {})[row["name"]] = dict(exitCode=row["exitCode"], oom=row["oom"])
        if self.state["phase"] == "stopping" and self.state["boot"] == self.boot:
            require(row["startedAt"] == self.state["since"][row["cid"]], f"Avvio esterno di {row['name']}")

    def inventory(self):
        rows = self.docker.inventory(set(self.expected))
        require(len(rows) == len(self.expected) and {r["name"] for r in rows} == set(self.expected),
                "Container mancante o estraneo acceso, inventario diverso dalla fotografia")
        for row in rows:
            self.verify(row)
        return {r["name"]: r for r in rows}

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
                self.say(f"Riavvio {name}, limite 60 s")
                try:
                    self.system.change("start", name)
                except Held as exc:
                    self.say(str(exc))  # final observation decides the outcome

    def compare_units(self):
        self.restore_runners(self.system.snapshot())
        deadline = self.clock() + self.cfg["runSeconds"]
        while True:
            current = self.system.snapshot()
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
        outcome = self._run(action, **options)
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

    def _run(self, action, *, dry=False, machine=False, r3=False):
        require(action in ("start", "stop") and (not machine or action == "stop")
                and (not r3 or action == "start"), "Operazione non valida")
        self.dry = dry
        self.load()
        phase = self.state.get("phase")
        stop = action == "stop"
        require(stop or phase, "Fotografia assente")
        units = self.system.snapshot()
        runners = self.check_runners(units)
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
            self.state.update(starts={}, java={})
        self.expected = {s["name"]: s for s in self.photo}
        rows = self.inventory()
        ctl = PowerController(self, rows)
        peers = self.peers
        active = {r["cid"] for r in rows.values() if r["running"]}
        keep_pair = False
        operate = False
        if fresh:
            for label, item in ctl.members.items():
                if "gate" in item and rows[label]["running"]:
                    row = rows[label]
                    generation, status = self.docker.gate_state(dict(containerName=label, observation=row),
                                                              item["gate"], self.clock()+30)
                    require(status in ("application", "armed", "arming")
                            and generation == (row["startedAt"], row["pid"]), f"Cancello cambiato per {label}")
            if not dry:
                path = self.directory / self.state["id"]
                publish(path.with_suffix(".json"), raw)
                lines = [f"{s['order']:2} {s['name']} {s['cid']} {s['image']}" for s in self.photo]
                lines.extend(f"{n} {u['active']} {u['enabled']}" for n, u in sorted(units.items()))
                publish(path.with_suffix(".txt"), ("\n".join(lines)+"\n").encode())
                self.save()
                self.say(f"Fotografia privata {path}.json e .txt")
        self.say(f"{len(rows)} container in fotografia, impronta {self.state['hash']}")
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
                    self.provider.operate("stop", peers, self.directory, self.state, self.save, dry)
                    if not dry:
                        rows = self.inventory()
                        require(not any(r["running"] for r in rows.values() if r["cid"] in peers),
                                "R3 ancora acceso")
                if not dry or not operate:
                    lease = self.provider.closed(blocked=not operate or reboot)
                    if dry and (machine or lease in ("QUIESCING", "BLOCKED")):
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
                lease = self.provider.closed(blocked=True)
                if dry and lease in ("QUIESCING", "BLOCKED"):
                    plan = secure_next_boot(self.provider, self.docker, self.directory, dry=True, automatic=True)
                    if plan:
                        self.say(plan)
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
        elif stop:
            lease = self.provider.closed(blocked=not operate or reboot)
            if not machine and lease in ("QUIESCING", "BLOCKED"):
                secure_next_boot(self.provider, self.docker, self.directory)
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
        self.compare_units()
        if not (r3 or keep_pair):
            lease = self.provider.closed(blocked=True)
            resume = (SUPERVISOR in self.missing and (self.directory / RECEIPT).exists() and supervisor_off())
            if lease in ("QUIESCING", "BLOCKED") or resume:
                secured = secure_next_boot(self.provider, self.docker, self.directory, automatic=True)
                if secured and SUPERVISOR in self.missing:
                    self.missing.remove(SUPERVISOR)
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
    parser.add_argument("--prova", action="store_true")
    if action != "secure":
        parser.add_argument("--macchina" if action == "stop" else "--con-r3", action="store_true")
    if action == "start":
        parser.add_argument("--avvio", action="store_true", help="solo per systemd")
    args = parser.parse_args()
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
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            if getattr(args, "avvio", False) and stopped_on_purpose(STATE, boot):
                say("OK spegnimento chiesto in questo avvio, non riaccendo")
                return 0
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
                                r3=getattr(args, "con_r3", False))
            say(outcome)
            return 1 if cycle.missing else 0
        finally:
            os.close(fd)
    except BlockingIOError:
        say("FERMO altra operazione in corso")
    except Held as exc:
        say(f"FERMO {exc}")
    except KeyboardInterrupt:
        say("INTERROTTO si può riprendere o invertire il comando")
        return 130
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, re.error) as exc:
        say(f"FERMO impossibile verificare dati o file locali ({type(exc).__name__})")
    return 1
