"""D-237/D-238, solo macchine e consegne sintetiche. Python >= 3.11.

Usare --lavoro DIR (o OUF_VM) fuori Git, un banco per directory.
immagine [--motore hyperv]
crea --minima | --consegna DIR   (Hyper-V richiede --switch interno con DHCP)
installa [--stacca-durante deposito]    ripetere installa dopo il taglio o 75
verifica, riavvia, verifica, riavvia, verifica, stacca, verifica
diagnosi, distruggi

La verifica misura l'istante di prima osservazione positiva. Lanciarla subito.
Per QEMU la macchina sintetica usa DHCP 10.0.2.15/24 e l'account di prova
ouf-lab è riservato. La consegna completa deve includere il checkout con
tests/integration. L'installatore deve poter operare senza uscita Internet.
"""
import argparse
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import re
import sys
import time
import traceback
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from macchina_motori import Qemu, HyperV, require

PHASES = ("pacchetti utenti docker reti autorita materiali distinta deposito certificati iam "
          "etcd gateway proxy a2 runner banche moduli catalogo apertura avvio").split()
COMMANDS = "immagine crea installa riavvia stacca verifica diagnosi distruggi".split()
STATES = "nuova immagine creazione avvio pronta installazione taglio spenta attesa verifica verificata distrutta".split()
ERRORS = {20: "systemd", 21: "avvio", 22: "https-moduli", 23: "postgres"}
MOTORS = {"qemu": Qemu, "hyperv": HyperV}


def parser():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--lavoro", type=Path, default=os.getenv("OUF_VM"))
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("immagine").add_argument("--motore", choices=MOTORS, default="qemu")
    create = commands.add_parser("crea")
    media = create.add_mutually_exclusive_group(required=True)
    media.add_argument("--minima", action="store_true")
    media.add_argument("--consegna", type=Path)
    create.add_argument("--switch", help="Hyper-V, switch interno dedicato")
    create.add_argument("--ram", type=int, help="MiB, multipli di 1024")
    create.add_argument("--disco", type=int, default=32, help="GiB virtuali")
    create.add_argument("--porta", type=int, default=2222)
    commands.add_parser("installa").add_argument("--stacca-durante", choices=PHASES)
    commands.add_parser("verifica").add_argument("--timeout", type=int, default=900)
    for name in ("riavvia", "stacca", "diagnosi", "distruggi"):
        commands.add_parser(name)
    return cli


@contextmanager
def locked(work):
    require(not any((p/".git").exists() for p in (work, *work.parents)))
    work.mkdir(mode=0o700, exist_ok=True)
    if os.name == "posix":
        require(work.stat().st_uid == os.getuid() and not work.stat().st_mode & 0o077)
    with (work/"banco.lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def report(s):
    # Proiezione positiva, mai copiare eccezioni, stdout, percorsi o dati del guest.
    def enum(key, choices):
        return s.get(key) if s.get(key) in choices else "-"
    return dict(motore=enum("motor", MOTORS), prova=enum("mode", ("minima", "completa")),
                stato=enum("state", STATES), comando=enum("command", COMMANDS),
                esito=enum("result", ("ok", "errore", "attesa", "in-corso", "ssh", *ERRORS.values())),
                riavvii=enum("reboots", (0, 1, 2)), faseInterrotta=enum("cutPhase", PHASES),
                staccoVerificato=s.get("recovered") is True,
                secondiDalBoot={k: v for k, v in s.get("seconds", {}).items()
                                if k in ("installazione", "riavvio1", "riavvio2", "stacco")
                                and type(v) in (float, int) and math.isfinite(v) and v >= 0})


class Bench:
    def __init__(self, work, motor, engines):
        self.path = work/"stato.json"
        if self.path.exists():
            s = json.loads(self.path.read_bytes())
            require(re.fullmatch("[a-f0-9]{32}", s["id"]) and s["work"] == str(work))
        else:
            s = dict(id=uuid.uuid4().hex, work=str(work), motor=motor, state="nuova",
                     reboots=0, seconds={})
        self.s = s
        self.vm = engines[s["motor"]](work, s)

    def save(self, **changes):
        self.s.update(changes)
        tmp = self.path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(self.s, f, allow_nan=False)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(self.path)

    def create(self, args):
        args.ram = args.ram or (3072 if args.minima else 16384)
        require(2048 <= args.ram <= 262144 and args.ram % 1024 == 0)
        require(16 <= args.disco <= 16384 and 1024 <= args.porta <= 65535)
        dns, root = "banco.vm.test", "-"
        if args.consegna:
            cfg = json.loads((args.consegna/"macchina.json").read_bytes())
            dns, root = cfg["dnsName"], cfg["paths"]["root"]
            require(re.fullmatch("[a-z0-9][a-z0-9.-]{1,62}[a-z0-9]", dns))
            require(re.fullmatch("/[A-Za-z0-9_./-]+", root) and ".." not in root.split("/"))
            if self.s["motor"] == "qemu":
                require(cfg["address"] == "10.0.2.15/24")
        self.save(state="creazione", dns=dns, root=root, port=args.porta, ram=args.ram,
                  mode="minima" if args.minima else "completa")
        self.vm.create(args)
        self.save(state="avvio")

    def recover(self):
        s = self.s
        if s["state"] == "spenta":
            self.vm.start()
            self.save(state="attesa")
        boot = self.vm.boot(previous=s["boot"])
        require(boot not in s["past"])
        if s["event"] == "installa":
            self.save(state="installazione", boot=boot, cutPhase=s["target"])
        elif s["event"] == "riavvia":
            self.save(state="verifica", boot=boot, reboots=s["reboots"]+1)
        else:
            self.save(state="verifica", boot=boot)

    def cut(self):
        s = self.s
        self.save(state="taglio", event=s["command"], past=[*s.get("past", []), s["boot"]])
        self.vm.cut()
        self.save(state="spenta")

    def install(self, phase):
        s = self.s
        if s["state"] == "pronta":
            require(s["mode"] != "minima" or phase in (None, "deposito"))
            self.save(state="installazione", target=phase)
        require(not phase or phase == s["target"])
        target = s["target"] if "cutPhase" not in s else None
        code, _ = self.vm.ssh("installa", phase=target or "-", cut=self.cut if target else None, timeout=3600)
        if s["state"] == "spenta":
            self.recover()
            return 0
        if code == 75:
            return 75
        require(code == 0 and not target)
        self.save(state="verifica")
        return 0

    def verify(self, timeout):
        s = self.s
        require(timeout > 0)
        deadline = time.monotonic() + timeout
        while True:
            code, value = self.vm.ssh("verifica", timeout=min(timeout, 300))
            if code == 0:
                digest, uptime = value.split()
                require(re.fullmatch("[a-f0-9]{64}", digest) and digest == s.get("digest", digest))
                seconds = float(uptime)
                require(math.isfinite(seconds) and seconds >= 0)
                recovered = s.get("event") == "stacca"
                label = "stacco" if recovered else ("riavvio"+str(s["reboots"]) if s["reboots"] else "installazione")
                s["seconds"].setdefault(label, seconds)
                self.save(state="verificata", digest=digest, recovered=recovered)
                return 0
            self.save(result=ERRORS.get(code, "ssh"))
            if time.monotonic() >= deadline or code not in (*ERRORS, 255):
                return 2
            time.sleep(3)

    def execute(self, args):
        s, cmd = self.s, args.command
        state = s["state"]
        if cmd == "immagine":
            require(state in ("nuova", "immagine") and args.motore == s["motor"])
            self.vm.image()
            self.save(state="immagine")
        elif cmd == "distruggi":
            if state not in ("nuova", "immagine", "distrutta"):
                self.vm.destroy()
            self.save(state="distrutta")
        elif cmd == "crea":
            if state == "immagine":
                self.create(args)
            else:
                require(state == "avvio" and args.minima == (s["mode"] == "minima"))
            self.save(state="pronta", boot=self.vm.boot())
        elif state in ("spenta", "attesa"):
            require(cmd == s["event"])
            self.recover()
        elif cmd == "installa":
            require(state in ("pronta", "installazione"))
            return self.install(args.stacca_durante)
        elif cmd == "verifica":
            require(state in ("verifica", "verificata"))
            return self.verify(args.timeout)
        elif cmd == "riavvia":
            require(state == "verificata" and s["reboots"] < 2)
            self.save(state="attesa", event=cmd, past=[*s.get("past", []), s["boot"]])
            require(self.vm.ssh("reboot")[0] in (0, 255))
            self.recover()
        elif cmd == "stacca":
            require(state == "verificata" and s["reboots"] == 2 and not s["recovered"])
            self.save(nonce=uuid.uuid4().hex)
            try:
                self.vm.ssh("scrivi", cut=self.cut)
            finally:
                if s["state"] == "verificata":
                    s.pop("nonce")
                    self.save()
            require(s["state"] == "spenta")
            self.recover()
        else:
            raise ValueError()
        return 0


def main(argv=None, engines=MOTORS):
    args = parser().parse_args(argv)
    bench = None
    try:
        require(args.lavoro)
        work = args.lavoro.resolve()
        with locked(work):
            bench = Bench(work, getattr(args, "motore", "qemu"), engines)
            if args.command == "diagnosi":
                print(json.dumps(report(bench.s)))
                return 0
            bench.save(command=args.command, result="in-corso")
            try:
                code = bench.execute(args)
                bench.save(result={0: "ok", 75: "attesa"}.get(code, bench.s["result"]))
            except Exception:
                bench.save(result="errore")
                raise
            print(json.dumps(report(bench.s)))
            return code
    except Exception:
        # The minimal machine holds only invented data: say exactly where it stopped.
        if bench is None or bench.s.get("mode", "minima") == "minima":
            traceback.print_exc()
        print(json.dumps(dict(comando=args.command, esito="errore") if bench is None else report(bench.s)))
        return 2


if __name__ == "__main__":
    sys.exit(main())
