"""D-228. Operator entry points and durable state around platform_restart."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
import uuid

from .docker import GateHeld
from .power_engine import InventoryDocker, PowerController, check_exit, frame, volatile
from .power_r3 import DOCKER, ROOT, SYSTEMCTL, Provider, checked, command, daemon
from .profile import Held, canonical, custody, integer, private_dir, require, sha, unique

STATE = Path("/var/lib/ouf-power")
CONFIG = ROOT / "ops/vps/ouf-power.json"


def publish(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, path)
    if sys.platform == "linux":
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def poweroff(docker):
    require(command(["/usr/bin/sync"], 120).returncode == 0, "Sincronizzazione del disco fallita")
    require(not docker.inventory(set()), "Container acceso durante la sincronizzazione")
    require(command([SYSTEMCTL, "--no-ask-password", "poweroff"], 30).returncode == 0,
            "systemd ha rifiutato lo spegnimento")


class Cycle:
    def __init__(self, directory, cfg, docker, provider, boot, say, *, clock=time.monotonic, sleep=time.sleep):
        self.directory, self.cfg, self.docker, self.provider = directory, cfg, docker, provider
        self.boot, self.say, self.clock, self.sleep = boot, say, clock, sleep
        self.journal = directory / "stato.json"
        self.state = {}
        self.photo = []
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
            self.photo = json.loads(raw, object_pairs_hook=unique)
            require(self.photo and self.state["config"] == sha(canonical(self.cfg)), "Configurazione cambiata")

    def capture(self):
        rows = [r for r in self.docker.inventory(set()) if r["running"]]
        require(rows, "Nessun container acceso, non sostituisco la fotografia")
        self.photo = sorted((frame(r, self.cfg) for r in rows), key=lambda s: (s["order"], s["name"]))
        require(len(self.peers) in (0, 2), "Coppia R3 incompleta")
        raw = json.dumps(self.photo, indent=2, sort_keys=True).encode() + b"\n"
        self.state = dict(id=uuid.uuid4().hex, phase="stopping", hash=sha(raw), config=sha(canonical(self.cfg)),
                          boot=self.boot, starts={}, java={}, since={r["cid"]: r["startedAt"] for r in rows})
        return raw

    @property
    def peers(self):
        return {s["cid"] for s in self.photo if s["order"] < 0}

    def verify(self, row):
        require(frame(row, self.cfg) == self.expected.get(row["name"]),
                f"Identità, immagine o collegamenti cambiati per {row['name']}")
        if not row["running"]:
            check_exit(row)
        if self.state["phase"] == "stopping":
            require(row["startedAt"] == self.state["since"][row["cid"]], f"Avvio esterno di {row['name']}")

    def inventory(self):
        rows = self.docker.inventory(set(self.expected))
        require(len(rows) == len(self.expected) and {r["name"] for r in rows} == set(self.expected),
                "Container mancante o estraneo acceso, inventario diverso dalla fotografia")
        for row in rows:
            self.verify(row)
        return {r["name"]: r for r in rows}

    def run(self, action, *, dry=False, machine=False, r3=False):
        require(action in ("start", "stop") and (not machine or action == "stop")
                and (not r3 or action == "start"), "Operazione non valida")
        self.dry = dry
        self.load()
        phase = self.state.get("phase")
        stop = action == "stop"
        require(stop or phase in ("off", "starting", "on"), "Fotografia assente o spegnimento incompleto")
        require(not stop or phase != "starting", "Avvio incompleto, riprendere ouf-accendi")
        fresh = stop and phase in (None, "on")
        if fresh:
            raw = self.capture()
        self.expected = {s["name"]: s for s in self.photo}
        rows = self.inventory()
        ctl = PowerController(self, rows)
        peers = self.peers
        active = {r["cid"] for r in rows.values() if r["running"]}
        if fresh:
            require(len(active) == len(rows), "Inventario cambiato prima dello stop")
            for label, item in ctl.members.items():
                if "gate" in item:
                    row = rows[label]
                    generation, status = self.docker.gate_state(dict(containerName=label, observation=row),
                                                              item["gate"], self.clock()+30)
                    require(status == "application" and generation == (row["startedAt"], row["pid"]),
                            f"Cancello di {label} non aperto, verificare il rilascio")
            if not dry:
                path = self.directory / self.state["id"]
                publish(path.with_suffix(".json"), raw)
                lines = [f"{s['order']:2} {s['name']} {s['cid']} {s['image']}" for s in self.photo]
                publish(path.with_suffix(".txt"), ("\n".join(lines)+"\n").encode())
                self.save()
                self.say(f"Fotografia privata {path}.json e .txt")
        self.say(f"{len(rows)} container in fotografia, impronta {self.state['hash']}")
        if dry:
            for label, row in rows.items():
                if row["cid"] in peers:
                    self.say(f"Solo R3 governa {label} {row['cid']}")
        if stop:
            require(self.state["boot"] == self.boot or not machine,
                    "Boot diverso, non spengo la macchina usando lo stop precedente")
            if phase == "off":
                require(not active, "Container riaccesi dopo lo stop")
            if peers and phase != "off":
                self.provider.operate("stop", peers, self.directory, self.state, self.save, dry)
                if not dry:
                    rows = self.inventory()
                    require(not any(r["running"] for r in rows.values() if r["cid"] in peers),
                            "R3 ancora acceso")
            if not dry or not peers or phase == "off":
                self.provider.closed(blocked=not peers or phase == "off")
        else:
            require(not r3 or len(peers) == 2, "R3 non presente nella fotografia")
            if peers & active:
                require(r3 and peers <= active and "r3-start" in self.state, "R3 acceso fuori sequenza")
            else:
                self.provider.closed(blocked=True)
            self.say("R3 richiesto dopo la piattaforma" if r3 else "R3 resta fermo")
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
                self.say("Prova, dopo zero attivi richiederei lo spegnimento della macchina")
            return "PROVA completata, nessuna modifica"
        if not stop:
            self.state["phase"] = "starting"
            self.save()
        plan = ctl.plan(action)
        report = dict(plan=plan, events=[])
        try:
            ctl.execute(plan, report, False)
        except Held as exc:
            code = exc.detail if isinstance(exc, GateHeld) else str(exc)
            raise Held(f"{report.get('container', 'Piattaforma')} non verificato ({code})") from None
        if not stop and r3:
            self.provider.operate("start", peers, self.directory, self.state, self.save, False)
        else:
            self.provider.closed(blocked=not stop or not peers or phase == "off")
        require(sha((self.directory / (self.state["id"]+".json")).read_bytes()) == self.state["hash"],
                "Fotografia cambiata durante l’operazione")
        final = self.inventory()
        for row in final.values():
            expected = not stop and (r3 or row["cid"] not in peers)
            require(row["running"] == expected and (not expected or row["health"] in (None, "healthy")),
                    f"Stato finale inatteso per {row['name']}")
        self.state["phase"] = "off" if stop else "on"
        self.save()
        if machine:
            if self.state.get("poweroff") == self.boot:
                return "OK spegnimento già richiesto in questo boot, R3 fermo"
            self.say("Zero attivi, sincronizzo il disco (120 s), ricontrollo e chiedo lo spegnimento (30 s)")
            poweroff(self.docker)
            self.state["poweroff"] = self.boot
            self.save()
            return "OK spegnimento macchina richiesto, R3 fermo"
        if stop:
            return "OK zero attivi, R3 fermo, macchina pronta per lo spegnimento"
        return "OK piattaforma pronta, R3 " + ("attivo" if r3 else "fermo")


def main(action):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--prova", action="store_true")
    parser.add_argument("--macchina" if action == "stop" else "--con-r3", action="store_true")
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
            if not args.prova:
                STATE.mkdir(mode=0o700, exist_ok=True)
            if STATE.exists():
                private_dir(STATE)
            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            docker = InventoryDocker(dict(docker=dict(path=DOCKER, sha256=checked(DOCKER)),
                                          dockerSocket="/run/docker.sock", receipts=str(STATE),
                                          stopTimeoutSeconds=cfg["stopSeconds"], inventoryTimeoutSeconds=120))
            say("Leggo inventario e identità, limite 120 s per inventario")
            cycle = Cycle(STATE, cfg, docker, Provider(cfg["r3"], say), boot, say)
            outcome = cycle.run(action, dry=args.prova, machine=getattr(args, "macchina", False),
                                r3=getattr(args, "con_r3", False))
            say(outcome)
            return 0
        finally:
            os.close(fd)
    except BlockingIOError:
        say("FERMO altra operazione in corso")
    except Held as exc:
        say(f"FERMO {exc}")
    except KeyboardInterrupt:
        say("INTERROTTO verificare l’esito e rilanciare lo stesso comando")
        return 130
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, re.error) as exc:
        say(f"FERMO impossibile verificare dati o file locali ({type(exc).__name__})")
    return 1
