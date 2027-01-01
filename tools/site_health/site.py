"""Lettura della generazione A5 già aperta. Non richiede il socket del motore."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
import subprocess
import time

from tools.analysis_mandate_deploy import clock
from tools.platform_restart import controller, identity, recovery, register
from tools.module_release.contract import digest
from tools.module_release.profile_options import validate_readiness
from tools.site_profile import expiry, renewal_state
from . import checks, owners
from .monitor import date
from .checks import Result, fresh

PLATFORM = Path("/opt/ouf-platform")
STATE = Path("/var/lib")
COPY_ROOT = Path("/var/backups/ouf-a5")
BOOT = Path("/proc/sys/kernel/random/boot_id")


def clock_health():
    observation = clock.observe()
    if not observation.sample.ready:
        return Result(2, observation.summary, status=75, human="verificare la fonte dell'ora")
    if observation.configured is None:
        return Result(1, observation.summary, status=75)
    if not observation.configured:
        return Result(1, observation.summary, human="verificare il servizio e il file orologio OUF")
    return Result(0, observation.summary)


def pinned(path, digest):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 16*1024*1024:
        raise ValueError
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError
    return json.loads(raw)


def load(path):
    return json.loads(expiry.read(path))


def probe(module, network, name=None, root=None):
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
    if role == "mcp" and (spec["port"] == 8081 or any(
            row["name"].startswith("MCP_SERVER_") for row in module.get("install", {}).get("env", []))):
        if spec["port"] != 8081 or "tls" in spec:
            raise ValueError
        # The monitor has no Docker socket or container namespace. Use the same
        # authenticated endpoint as the Gateway, never the loopback port by IP.
        tls = dict(address=target, serverName=module["container"], caFile=str(root/"ca.pem"))
        ok = controller.http_ready(dict(request, port=8080, tls=tls),
                                   client=(root/"gateway/gateway.pem", root/"gateway/gateway.key"))
    else:
        ok = controller.http_ready(request)
    if ok and spec.get("functionsPath") is not None:
        ok = controller.http_ready(dict(request, path=spec["functionsPath"]))
    elapsed = round(1000*(time.monotonic()-start))
    if not ok:
        return Result(2, "sonda di disponibilità fallita", "OUF ripete la sonda senza riavviare",
                      "verificare dipendenze, TLS e giornale del modulo", status=75)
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


def catalogs():
    """Observe the local timer without the Docker socket or an external request."""
    from tools.ontopia_egress import live
    if (live.ROOT/"alert").exists():
        return Result(1, "porta sospesa", human="verificare recinto e rinnovo dei cataloghi")
    if not live.CURRENT.is_file() or live.PENDING.exists():
        return Result(0, "attivazione della porta in attesa", status=75)
    if (live.ROOT/"dns-alert").exists():
        return Result(0, "destinazioni in attesa, copia locale disponibile", status=75)
    return Result(0, "porta configurata, nessun avviso locale")


def schedule():
    for suffix in ("", "-controllo"):
        unit = "ouf-salvataggio"+suffix+".timer"
        out = subprocess.run(["/usr/bin/systemctl", "show", unit, "--property=ActiveState,UnitFileState"],
                             timeout=3, capture_output=True, check=True, text=True)
        props = dict(line.split("=", 1) for line in out.stdout.splitlines())
        if props["ActiveState"] != "active" or props["UnitFileState"] != "enabled":
            cause = "copie spente" if not suffix else "controllo delle copie spento"
            return Result(1, cause+" · timer inattivo o disabilitato", human="verificare "+unit)
    return Result(0, "copia notturna e controllo orario programmati")


def reconstruction():
    path = STATE/"ouf-ripristino.json"
    if path.exists():
        journal = load(path)
        if journal["finished"] is not True or journal["pending"] is not None:
            return Result(1, "ricostruzione a metà · il ripristino non è concluso",
                          "OUF conserva i passi completati", "lasciare il supporto protetto montato per la ripresa automatica")
    return Result(0, "nessuna ricostruzione in sospeso")


def night(folder, now):
    path = STATE/"ouf-riaccensione.json"
    if not path.exists():
        return Result(0, "nessuna copia in corso")
    marker = load(path)
    legacy = isinstance(marker,list)
    if legacy:
        marker = dict(phase="COPY", enabled=marker)
    phase = marker["phase"]
    if phase in ("INSTALL","RESTORE"):
        return Result(0, "nessuna copia in corso")
    if phase not in ("COPY","WAKE") or "ouf-platform-start.service" not in marker["enabled"]:
        raise ValueError
    start = marker.get("since", path.stat().st_mtime)
    fresh(start, now, now)
    if phase == "WAKE":
        reason = marker.get("failure")
        if reason:
            if not re.fullmatch(r"[a-zA-Z0-9_]{1,64}(?: [a-zA-Z0-9_.-]{1,80})?", reason):
                raise ValueError
            return Result(2, "riaccensione fallita · "+reason, "OUF riprova automaticamente",
                          "verificare il servizio e la ricevuta di avvio", since=start)
        return Result(int(now-start >= 3600), "riaccensione in corso dopo la copia", since=start)
    if not legacy and not recovery.COPY_PAUSE.exists():
        return Result(int(now-start >= 6*3600), "copia in attesa di arresto o ripresa", since=start)
    profile = folder/"profilo.json"
    nightly = not profile.is_file() or load(profile).get("nightly") is True
    cause = ("copia notturna" if nightly else "copia su richiesta")+" · moduli fermi per il salvataggio"
    if now-start >= 6*3600:  # TimeoutStartSec di ouf-salvataggio.service
        return Result(1, cause+" · oltre il tempo previsto di 6 ore", maintenance=True,
                      human="controllare i servizi di salvataggio e riaccensione", since=start)
    return Result(0, cause, since=start, maintenance=True)


def attempt(folder, now, nightly=True):
    path = folder/"tentativo.json"
    if not path.exists():
        return None
    row = load(path)
    since = row["since"]
    fresh(since, now, now)
    if row["state"] in ("RUNNING","PUBLISHING") and row.get("boot") and (
            row["boot"] != BOOT.read_bytes().decode("ascii").strip() or
            not (Path("/proc")/str(int(row["pid"]))).exists()):
        return Result(1, "processo di copia interrotto · esito in verifica", since=since)
    if row["state"] == "INTERRUPTED":
        retry = "ripetizione automatica prevista" if now-since < 6*3600 else "prossima copia notturna"
        if not nightly:
            retry = "verificare la riaccensione e richiedere nuovamente la copia"
        return Result(1, "salvataggio interrotto · "+retry, since=since)
    if row.get("failure"):
        if not re.fullmatch("[A-Za-z0-9_]+", row["failure"]):
            raise ValueError
        return Result(1, "ultimo salvataggio fallito · "+row["failure"], since=since)
    if row["state"] == "DEFERRED":
        if now-since < 6*3600:
            return None
        reason = {"ONTOPIA":"cambio OntoPiA","MAINTENANCE":"manutenzione","SERVICE":"servizio in attesa"}
        return Result(1, "copia rinviata da oltre 6 ore per "+reason[row["reason"]], since=since)
    if row["state"] in ("RUNNING","PUBLISHING"):
        if now-since < 6*3600:
            return None
        return Result(1, "salvataggio interrotto o oltre 6 ore", since=since)
    if row["state"] != "OK":
        raise ValueError
    return Result(0, "ultimo salvataggio verificato e pubblicato")


def permissions(root):
    path = root/"journal/policy/status.json"
    if not path.exists():
        return Result(1, "osservazione della politica assente")
    row = load(path)
    if row.get("state") == "REVIEW":
        detail = "Permesso tecnico revocato o identità di servizio diversa"
        cause = detail if row.get("reason") == detail else "politica o ruoli da verificare"
        return Result(1, "REVIEW · "+cause, human="verificare la decisione sui permessi")
    if row.get("state") == "WAIT":
        return Result(1, "lettura dei permessi in attesa")
    if "completedAt" not in row:
        raise ValueError
    return Result(0, "permessi tecnici verificati")


def altered():
    return Result(1, "copia alterata · archivio o impronta non corrispondente",
                  human="conservare le copie e verificare gli archivi prima del ripristino")


def runs(folder):
    return sorted(p.name for p in folder.iterdir() if re.fullmatch("[0-9]{20}", p.name))


def integrity(folder, now):
    names = runs(folder)
    if not names:
        return None  # Nessun esito positivo con cui chiudere un episodio.
    path = folder/"integrita.json"
    report = load(path) if path.exists() else None
    latest = int(names[-1])//1000000
    if report is not None:
        if type(report["ok"]) is not bool:
            raise ValueError
        if not report["ok"]:
            return altered()
        pins = report["copies"]
        when = report["when"]
        fresh(when, now, now)
        if not isinstance(pins, dict) or not pins or not all(
                re.fullmatch("[0-9]{20}", name) and re.fullmatch("[0-9a-f]{64}", pin)
                for name, pin in pins.items()):
            raise ValueError
        for name in names:
            if (folder/name).is_symlink():
                raise ValueError
            if name in pins and pins[name] != hashlib.sha256(expiry.read(folder/name/"manifest.json")).hexdigest():
                return altered()
        if set(pins) == set(names) and latest <= when:
            # Il controllo orario riusa la verifica completa per meno di 24 ore.
            if now-when < 25*3600:
                return Result(0, "archivi verificati per tutte le copie conservate")
            return Result(1, "verifica di integrità scaduta", human="controllare il timer di verifica oraria")
        if names[-1] in pins or latest < when:
            return Result(1, "verifica di integrità incoerente con le copie conservate",
                          human="controllare le date e le impronte delle copie")
    # Fra pubblicazione e primo controllo orario può esserci anche una rotazione.
    published = folder/"pubblicata.json"
    if published.exists():
        row = load(published)
        if row["folder"] == names[-1] and latest <= row["when"] <= now:
            latest = row["when"]
    if 0 <= now-latest < 3600:
        return None
    return Result(1, "verifica di integrità assente o riferita ad altre copie",
                  human="controllare l'ultima verifica oraria")


def copies(spec, now):
    if spec.get("disabled"):
        return Result(0, "copie su richiesta · nessuna copia · "+spec["disabled"])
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

    names = [] if spec.get("nightly") is False and not folder.exists() else runs(folder)
    if not names:
        if spec.get("nightly") is False:
            return Result(0, "copie su richiesta · nessuna copia completa")
        return Result(1, "nessuna copia completa prodotta", human="verificare il timer notturno")
    latest = names[-1]
    ack = folder/"prelevata.json"
    record = load(ack) if ack.exists() else None
    try:
        produced = receipt(latest)
        if record:
            confirmed = produced if record["folder"] == latest else receipt(record["folder"])
            if confirmed["pin"] != record["pin"]:
                return altered()
    except (ValueError, KeyError, TypeError, FileNotFoundError):
        return altered()
    if spec.get("nightly") is False:
        stamp = int(latest)//1000000
        fresh(stamp, now, now)
        return Result(0, "copie su richiesta · ultima "+date(stamp))
    return checks.copies(produced, record, now)


def maintenance():
    def props(unit, fields):
        out = subprocess.run(["/usr/bin/systemctl", "show", "ouf-mcp-maintenance."+unit,
                              "--property="+fields], timeout=3, capture_output=True, check=True, text=True)
        return dict(line.split("=", 1) for line in out.stdout.splitlines())
    timer = props("timer", "ActiveState")
    # systemctl prints the timer's own last trigger as text ("3min 39.01s"), the service's start as a number.
    worker = props("service", "Result,ExecMainStatus,ExecMainStartTimestampMonotonic")
    when = int(worker["ExecMainStartTimestampMonotonic"])/1_000_000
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
    sources = [item["gate"]["identity"] for level in cfg.get("levels", []) for item in level["containers"]
               if item.get("gate", {}).get("identity", {}).get("source") == "module-install"]
    if sources:
        with identity.release_locks(sources):
            active = identity.current_generation(cfg)["generation"]["active"]
        for name, cid in active.items():
            if cid != cfg["generation"]["active"][name] and state["services"][name].get("cid") != cid:
                return Result(2, "versione sorvegliata diversa dal rilascio pubblicato",
                              human="confrontare ouf-rilasci e la ricevuta di avvio")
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
        except Exception as error:
            # Una sorgente non leggibile non impedisce la verifica delle altre.
            item = Result(1, "dato assente, incoerente o scaduto",
                          human="verificare la fonte e l'ultimo aggiornamento", status=owners.sql_status(error))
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
            result = self.check(key, probe, module, batch["instance"]["network"], name, Path(self.config["root"]))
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

    def backup_spec(self):
        spec = self.config.get("backup", {})
        # Le installazioni precedenti potevano escludere il runner registrato
        # prima che il lanciatore installasse profilo e timer.
        if "path" not in spec:
            folder = Path(spec.get("directory", COPY_ROOT))
            profile = folder/"profilo.json"
            if profile.is_file():
                try:
                    nightly = load(profile).get("nightly") is True
                except (OSError, ValueError, AttributeError):
                    self.rows["Profilo copie"] = Result(1, "profilo delle copie illeggibile")
                else:
                    return dict(directory=str(folder), nightly=nightly)
        return spec

    def paused(self, spec):
        if "directory" not in spec:
            return False
        label = "Copia su richiesta" if spec.get("nightly") is False else "Copia notturna"
        self.check(label, night, Path(spec["directory"]), self.now)
        return self.rows[label].maintenance

    def modules(self):
        """Stesse fonti del riepilogo, utilizzabili anche prima del boot systemd."""
        if self.paused(self.backup_spec()):
            return self.rows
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
        self.check("Permessi CSV", permissions, root)
        self.check("Gateway", gateway, root)
        self.check("OntoPiA", mirror, root, batch)
        if "liveFiles" in batch["ontopia"]:
            self.check("Cataloghi dal vivo", catalogs)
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
        self.check("Orologio M8", clock_health)
        self.check("Ricostruzione", reconstruction)
        spec = self.backup_spec()
        if self.paused(spec):
            # L'assenza delle sonde sospese non chiude gli episodi già aperti.
            return self.rows
        if "directory" in spec:
            self.check("Tentativo di copia", attempt, Path(spec["directory"]), self.now, spec.get("nightly", True))
            if spec.get("nightly", True):
                self.check("Programmazione copie", schedule)
                self.check("Integrità copie", integrity, Path(spec["directory"]), self.now)
        self.check("Generazione", self.generation)
        self.check("Manutenzione MCP", maintenance)
        self.check("Rilasci", releases)
        if "path" in spec:
            self.check("Salvataggi", lambda: checks.backup(Path(spec["path"]), spec, self.now))
        elif spec:
            self.check("Salvataggi", copies, spec, self.now)
        else:
            self.rows["Salvataggi"] = Result(0, "copie su richiesta · nessuna copia · chiave pubblica assente")
        return self.incidents()

    def incidents(self):
        cfg = self.config
        for module in owners.MODULES:
            specs = cfg.get("modules", {}).get(module, {})
            if module in self.receipts:
                key = "Lettore attese "+module
                try:
                    rows = owners.attention(module, self.receipts.get(module), self.now, self.hostaddr)
                except Exception as error:
                    self.rows[key] = Result(1, "proiezione operativa non leggibile",
                                            human="verificare migrazione, vista e permessi salute",
                                            status=owners.sql_status(error))
                else:
                    missing = [name for name, row in rows.items() if row.status]
                    self.rows[key] = (Result(1, "copertura mancante · "+", ".join(missing), status=3)
                                      if missing else Result(0, "proiezione operativa verificata"))
                    for code, row in rows.items():
                        if code == "MCP_RECEIPT_WAIT" and specs.get("queue") == owners.SOURCES["mcp"]["queue"]:
                            # Conservare l’identità dell’avviso già inviato dal lettore UNKNOWN.
                            self.rows["Lavori fermi mcp"] = Result(
                                row.level, code+" · "+row.cause, row.automatic, row.human, row.since, status=row.status)
                        else:
                            self.rows[module+" "+code] = row
            for field, kind in (("incidents", "incidenti"), ("queue", "lavori fermi")):
                if field == "queue" and field not in specs and module != "mcp":
                    continue
                key = kind.capitalize()+" "+module
                if key == "Lavori fermi mcp" and key in self.rows:
                    continue
                if field in specs:
                    self.check(key, owners.observe, module, self.receipts.get(module), specs[field], kind,
                               self.now, self.hostaddr)
                else:
                    self.rows[key] = Result(1, "lettura non configurata",
                                            human="associare la proiezione autorizzata del modulo", status=3)
        return self.rows
