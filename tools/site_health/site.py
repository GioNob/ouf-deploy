"""Lettura della generazione A5 già aperta. Non richiede il socket del motore."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import time

from tools.platform_restart import controller, register
from tools.module_release.contract import digest
from tools.module_release.profile_options import validate_readiness
from tools.site_profile import expiry, renewal_state
from . import checks, owners
from .checks import Result, fresh

PLATFORM = Path("/opt/ouf-platform")
STATE = Path("/var/lib")
BOOT = Path("/proc/sys/kernel/random/boot_id")


def pinned(path, digest):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 16*1024*1024:
        raise ValueError
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError
    return json.loads(raw)


def load(path):
    return json.loads(expiry.read(path))


def probe(module, network, name=None):
    # L'indirizzo di loopback del cancello appartiene al namespace del processo.
    spec = module["readiness"]
    role = module.get("module", name)
    if name is not None and role != name:
        raise ValueError
    if role is not None:
        validate_readiness(role, spec)
    target = module["networks"][network]["ipv4"]
    if spec.get("tls", {}).get("address", target) != target or (
            spec["path"] == "/actuator/health/readiness" and "tls" not in spec):
        raise ValueError
    start = time.monotonic()
    request = dict(spec, address=target, timeoutSeconds=2)
    ok = controller.http_ready(request)
    if ok and spec.get("functionsPath") is not None:
        ok = controller.http_ready(dict(request, path=spec["functionsPath"]))
    elapsed = round(1000*(time.monotonic()-start))
    if not ok:
        return Result(2, "sonda di disponibilità fallita", "OUF ripete la sonda senza riavviare",
                      "verificare dipendenze, TLS e giornale del modulo")
    return Result(0, f"risposta valida in {elapsed} ms"), elapsed


def latency(points, now, elapsed, limit):
    points[:] = [p for p in points if 0 < now-p[0] <= 3600][-29:]
    points.append([now, elapsed])
    values = sorted(p[1] for p in points)
    p95 = values[(95*len(values)-1)//100]
    warning = len(values) >= 5 and p95 > limit
    return Result(int(warning), f"p95 {p95} ms su {len(values)} sonde, soglia {limit} ms",
                  "misura informativa, nessun blocco dei rilasci",
                  "verificare il carico e le dipendenze" if warning else "nessun intervento")


def releases():
    doc = register.collect()
    if doc["errori"] or not set(owners.MODULES) <= {r["modulo"] for r in doc["moduli"]}:
        raise ValueError
    if any(r["daGuardare"] or r["avvisi"] or not r["inUso"] for r in doc["moduli"]):
        return Result(1, "ricevute incomplete o rilascio da riconciliare",
                      human="verificare il registro A2 prima di intervenire")
    return Result(0, "registro A2 coerente")


def gateway(root):
    from tools.site_profile.control import observed
    observed(root, time.time())
    return Result(0, "osservazioni APISIX ed etcd recenti")


def copies(spec, now):
    if spec.get("disabled"):
        return Result(1, "copie spente · "+spec["disabled"], human="verificare il profilo di salvataggio")
    folder = Path(spec["directory"])

    def receipt(run):
        path = folder/run
        if not re.fullmatch("[0-9]{20}", run) or path.is_symlink():
            raise ValueError
        raw = expiry.read(path/"manifest.json")
        doc = json.loads(raw)
        if doc["physical"] != "a5" or doc["sealed"] is not True:
            raise ValueError
        for name in ("host-files","docker-inventory"):
            archive = path/(name+".age")
            if (archive.is_symlink() or not archive.is_file() or
                    not archive.stat().st_size == doc["archives"][name]["cipherBytes"] > 0):
                raise ValueError
        return dict(folder=run, pin=hashlib.sha256(raw).hexdigest())

    latest = max((p.name for p in folder.iterdir() if re.fullmatch("[0-9]{20}", p.name)), default=None)
    if not latest:
        return Result(1, "nessuna copia completa prodotta", human="verificare il timer notturno")
    ack = folder/"prelevata.json"
    record = load(ack) if ack.exists() else None
    produced = receipt(latest)
    if record and record["folder"] != latest and receipt(record["folder"])["pin"] != record["pin"]:
        return Result(1, "impronta della copia prelevata incoerente")
    return checks.copies(produced, record, now)


def maintenance():
    def props(unit, fields):
        out = subprocess.run(["/usr/bin/systemctl", "show", "ouf-mcp-maintenance."+unit,
                              "--property="+fields], timeout=3, capture_output=True, check=True, text=True)
        return dict(line.split("=", 1) for line in out.stdout.splitlines())
    timer = props("timer", "ActiveState,LastTriggerUSecMonotonic")
    worker = props("service", "Result,ExecMainStatus")
    when = int(timer["LastTriggerUSecMonotonic"])/1_000_000
    if (timer["ActiveState"] != "active" or not when or not 0 <= time.monotonic()-when < 120
            or worker["Result"] != "success" or worker["ExecMainStatus"] != "0"):
        return Result(1, "riconciliazione MCP ferma o in errore", "il timer richiama il worker",
                      "controllare ouf-mcp-maintenance.service e ouf-stato")
    return Result(0, "ultimo passaggio del worker regolare")


def mirror(root, batch):
    ok, _ = renewal_state.mirror_status(root, batch["ontopia"])
    if ok:
        return Result(0, "copia confermata e controllo nei tempi")
    record = load(root/"ontopia-updates/release.json")
    reason = renewal_state.MIRROR_REASONS[record["reason"]]
    if record["reason"] == "REJECTED" and record["rejected"]["cause"] == "REFUSED":
        reason = renewal_state.MIRROR_REASONS["REFUSED"]
    if record["reason"] == "RETURN" and record.get("rejected"):
        reason = "copia rifiutata da Semantic, ripristino precedente in corso"
    if record["reason"] == "OK":
        reason = "candidato, rifiuto o controllo in ritardo"
    return Result(1, reason, "ultima copia confermata disponibile, aggiornamento in attesa",
                  "verificare timer, conferma e indici con ouf-stato", record["since"])


def renewals(folder, name, pin):
    profile = pinned(folder/name, pin)
    root = Path(profile["credential"]).parent.parent
    fault = root/"renewals"/name
    paths = [fault] if fault.exists() else [renewal_state.record(profile, k) for k in profile["files"]]
    clock = renewal_state.clock()
    return max((checks.token(load(p), clock) for p in paths), key=lambda r:r.level)


def guardian(cfg, pin, now):
    folder = Path(cfg["receipts"])
    state = load(folder/"guardian.json")
    if state["boot"] != BOOT.read_text().strip() or state["profile"] != pin:
        raise ValueError
    if not state["enabled"] or (folder/"stopped").exists() or any(folder.glob("stop-*.pending")):
        return Result(2, "arresto richiesto o avvio non confermato", "OUF rispetta la sospensione",
                      "verificare la finestra di arresto e ouf-stato")
    fresh(state["at"], now, 60)
    if not cfg["generation"]["active"].keys() <= state["services"].keys():
        raise ValueError
    return state["services"]


def internal(folder, files, now):
    tls = pinned(folder/"tls.json", files["tls.json"])
    generation = tls["inventory"]["generation"]
    if not re.fullmatch("[a-z0-9][a-z0-9-]{0,62}", generation):
        raise ValueError
    data = load(STATE/("ouf-"+generation+"-tls")/"scadenze.json")
    at = expiry.instant(data["checkedAt"])
    fresh(at, now, 36*3600)
    if not expiry.required(tls["rows"]) <= data["items"].keys():
        raise ValueError
    return at, data["items"]


def database_address(cfg, batch, state):
    peer = batch["instanceReceipt"]
    name = peer["container"]
    (network, ident, addr), = state[name]["databaseEndpoints"]
    if (cfg["generation"]["active"][name] != peer["postgresCid"]
            or (network, ident) != (peer["network"], peer["networkId"])
            or ipaddress.IPv4Address(addr) not in ipaddress.IPv4Network(peer["subnet"])):
        raise ValueError
    return addr


class Site:
    def __init__(self, config, samples, now):
        self.config, self.samples, self.now = config, samples, now
        self.rows = {}
        self.hostaddr = None

    def check(self, key, fn, *args):
        try:
            item = fn(*args)
            if not isinstance(item, Result):
                return item
            if item.since is not None:
                fresh(item.since, self.now, self.now)
        except Exception:
            # Una sorgente non leggibile non impedisce la verifica delle altre.
            item = Result(1, "dato assente, incoerente o scaduto",
                          human="verificare la fonte e l'ultimo aggiornamento")
        self.rows[key] = item

    def disk(self, path):
        usage = shutil.disk_usage(path)
        key = "disco-"+str(path.stat().st_dev)
        if key in self.disks:
            return None
        self.disks[key] = checks.disk(self.samples.setdefault(key, []), self.now, usage.total, usage.free)
        return self.disks[key]

    def platform(self, cfg, cfg_pin, batch):
        services = batch["recovery"]["services"]
        if {s["name"] for s in services.values()} != cfg["generation"]["active"].keys():
            raise ValueError
        state = self.check("Guardiano", guardian, cfg, cfg_pin, self.now)
        if state is not None:
            self.rows["Guardiano"] = Result(0, "attivo e aggiornato")
            if "postgres" in services:
                self.check("Rete PostgreSQL", self.database_network, batch, cfg, state)
            for role, binding in services.items():
                self.check("Servizio "+role, checks.service, state[binding["name"]], self.now)
        self.availability(batch)
        return Result(0, "inventario dei servizi verificato")

    def database_network(self, batch, cfg=None, state=None):
        if cfg is None:
            pin = load(PLATFORM/"installation.json")["profileSha256"]
            cfg = pinned(PLATFORM/"profile.json", pin)
            state = guardian(cfg, pin, self.now)
            if isinstance(state, Result):
                return state
        self.hostaddr = database_address(cfg, batch, state)
        return Result(0, "istanza e rete verificate dal guardiano")

    def availability(self, batch):
        for name in owners.MODULES:
            module = batch["modules"][name]
            key = "Disponibilità "+name
            result = self.check(key, probe, module, batch["instance"]["network"], name)
            if result is not None:
                self.rows[key], elapsed = result
                self.check("Latenza "+name, latency, self.samples.setdefault(name, []),
                           self.now, elapsed, self.config.get("latencyMs", 1000))

    def batch(self):
        folder = Path(self.config["root"])/"servizi/live"
        batch = pinned(folder/"d213.json", self.config["batchSha256"])
        root = folder.parent.parent
        if batch["status"] != "CREATED" or Path(batch["transport"]["inbox"]).parent != root:
            raise ValueError
        return batch

    def modules(self):
        """Stesse fonti del riepilogo, utilizzabili anche prima del boot systemd."""
        batch = self.batch()
        self.receipts = batch["receipts"]
        if (PLATFORM/"installation.json").exists():
            self.check("Rete PostgreSQL", self.database_network, batch)
        self.availability(batch)
        return self.incidents()

    def generation(self):
        batch = self.batch()
        root = Path(self.config["root"])
        folder = root/"servizi/live"
        cfg_pin = load(PLATFORM/"installation.json")["profileSha256"]
        cfg = pinned(PLATFORM/"profile.json", cfg_pin)
        binding = cfg["recovery"].get("ontopia")
        if (binding is not None or "weekly" in batch["ontopia"]["policy"]) and (
                binding != dict(root=root.as_posix(), batchSha256=digest(batch))):
            raise ValueError
        self.receipts = batch["receipts"]
        self.check("Gateway", gateway, root)
        self.check("OntoPiA", mirror, root, batch)
        files = batch["access"]["files"]
        names = [name for name in files if re.fullmatch(r"tokens-[a-z0-9-]+\.json", name)]
        if not names:
            self.rows["Token"] = Result(1, "nessun produttore censito", human="verificare la distinta")
        for name in names:
            self.check("Token "+name[7:-5], renewals, folder, name, files[name])
        tls = self.check("TLS interno", internal, folder, files, self.now)
        if tls is not None:
            at, items = tls
            self.rows["TLS interno"] = Result(0, "inventario aggiornato")
            for name, row in items.items():
                if name in expiry.IMPACT or re.fullmatch("chain-[0-9]+-[0-9]+", name):
                    self.check("Certificato "+name, checks.certificate, row, at, self.now)
        if "caddy" in batch["recovery"]["services"]:
            self.check("TLS pubblico", lambda: checks.public(load(root/"journal/tls-pubblico.json"), self.now))
        self.check("Servizi", self.platform, cfg, cfg_pin, batch)
        return Result(0, "distinta di apertura verificata")

    def collect(self):
        cfg = self.config
        self.disks = {}
        self.receipts = {}
        for index, path in enumerate(dict.fromkeys(["/", cfg["root"], *cfg.get("volumes", [])])):
            self.check(f"Disco {index+1}", self.disk, Path(path))
        for key in list(self.samples):
            if key.startswith("disco-") and key not in self.disks:
                del self.samples[key]
        self.check("Memoria", lambda: checks.memory(Path("/proc/meminfo").read_text(),
                                                   cfg.get("reserveMiB", 2048)))
        self.check("Generazione", self.generation)
        self.check("Manutenzione MCP", maintenance)
        self.check("Rilasci", releases)
        if "backup" in cfg and "path" not in cfg["backup"]:
            self.check("Salvataggi", copies, cfg["backup"], self.now)
        elif "backup" in cfg:
            self.check("Salvataggi", lambda: checks.backup(Path(cfg["backup"]["path"]), cfg["backup"], self.now))
        else:
            self.rows["Salvataggi"] = Result(1, "copie spente · chiave pubblica assente")
        return self.incidents()

    def incidents(self):
        cfg = self.config
        for module in owners.MODULES:
            specs = cfg.get("modules", {}).get(module, {})
            for field, kind in (("incidents", "incidenti"), ("queue", "lavori fermi")):
                if field == "queue" and field not in specs and module != "mcp":
                    continue
                key = kind.capitalize()+" "+module
                if field in specs:
                    self.check(key, owners.observe, module, self.receipts.get(module), specs[field], kind,
                               self.now, self.hostaddr)
                else:
                    self.rows[key] = Result(1, "lettura non configurata",
                                            human="associare la proiezione autorizzata del modulo")
        return self.rows
