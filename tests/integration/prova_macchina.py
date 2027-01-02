"""D-237/D-238, solo macchine e consegne sintetiche. Python >= 3.11.

Usare --lavoro DIR (o OUF_VM) fuori Git, un banco per directory.
modello [--variante laboratorio|ricerca-esterna|produzione-locale|prova-actions] > parametri.json
immagine [--motore hyperv]
crea --minima | --consegna DIR   (Hyper-V richiede --switch interno con DHCP)
Ripetere --variante su crea. Custodia manuale salvo --custode-sintetico.
installa [--stacca-durante deposito]    ripetere installa dopo il taglio o 75
verifica, riavvia, verifica, riavvia, verifica, stacca, verifica
oppure, solo in laboratorio con custode sintetico, verifica, aggiorna, verifica, riavvia,
verifica, ritorno, copia, verifica
stato, diagnosi, distruggi

La verifica misura l'istante di prima osservazione positiva. Lanciarla subito.
Per QEMU la macchina sintetica usa DHCP 10.0.2.15/24 e l'account di prova
ouf-lab è riservato. La consegna completa deve includere il checkout con
tests/integration. Solo prova-actions richiede Internet filtrata e identificativi
su modello e crea. Eseguire prepara-azioni prima di installa. Dopo la prima
attesa osservare systemd, anche con installa --stacca-durante iam.
"""
import argparse
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1])]
from scripts.a5 import diagnostics, local_a2
import macchina_guest as guest
from macchina_motori import Qemu, HyperV, require

PHASES = ("pacchetti utenti docker reti autorita materiali distinta deposito certificati "
          "etcd gateway a2 runner banche iam proxy control moduli lettori catalogo apertura caddy avvio salute").split()
COMMANDS = "immagine crea prepara-azioni installa riavvia stacca aggiorna ritorno copia verifica collaudo diagnosi distruggi".split()
STATES = "nuova immagine creazione avvio pronta installazione taglio spenta attesa verifica verificata distrutta".split()
ERRORS = {20: "systemd", 21: "avvio", 22: "https-moduli", 23: "postgres",
          24: "onboarding", 25: "semantic", 26: "udp", 27: "ingestion", 28: "mcp",
          29: "HTTPS e API MCP", 30: "letture e separazione S3", 31: "M8 TLS", 32: "etcd",
          33: "pagina e accesso HUMAN", 34: "policy ACTIVE e scope IAM",
          35: "registro ouf-rilasci", 36: "istanza e catalogo con ACK", 37: "stato e incidenti Gateway",
          38: "Attesa sincronizzazione orologio", 39: "porta dei cataloghi dal vivo"}
MOTORS = {"qemu": Qemu, "hyperv": HyperV}
VARIANTS = ("laboratorio", "ricerca-esterna", "produzione-locale", "prova-actions")
VOTES = {"iam", "human-bootstrap", "human-active", "a2-draft", "a2-created", "a2-live",
         *("rilascio-"+k for k in ("banche", "bootstrap", "onboarding", "gateway",
                                   "semantic", "udp", "ingestion", "mcp", "apertura"))}
REASONS = {"dns-banco": "Preparazione DNS del banco fallita",
           "iam-voto": "aggiunte IAM da esaminare", "risorse": "spazio o RAM insufficienti nel guest", "installata": "installazione conclusa",
           "attesa": "servizio o ricevuta in attesa", "custode": "piano o decisione HUMAN rifiutata",
           "input": "verificare input e permessi", "piano": "verificare piano e ricevute",
           "apt": "verificare pacchetti Debian", "clock": "verificare ora e nome macchina",
           "fase": "fase in corso", "comando": "comando della fase fallito",
           "certificati": "verificare emissione e ACK TLS", "a2": "verificare finestra e giornale A2",
           "rete": "rete o indirizzo diverso dal piano A5", "motore": "verificare motore, unità e binari A5",
           "lettore": "accesso SQL del lettore rifiutato", "deposito": "verificare il profilo SeaweedFS",
           "dipendenza": "manca un file o comando locale", "immagine": "immagine locale assente o diversa",
           "distinta": "verificare distinta e contratti", "supporto": "verificare supporto e impronte"}
ROLES, CONTAINERS = guest.ROLES, guest.CONTAINERS
ACCESS, TLS = "Ruoli e permessi", "Certificati"
# What a machine without practices or data cannot prove. Every other gap stops the rehearsal.
# With None the reason belongs to the published interface, whatever the name of the item.
LIMITS = {
    (ACCESS, "nessuna rotta o strumento di lettura isola questa autorizzazione"): None,
    (ACCESS, "nessuna lettura pubblica la raggiunge, la prova positiva creerebbe dati"): None,
    (ACCESS, "nessuna lettura riuscita con dati sintetici"):
        {"chatbot "+k for k in ("discovery", "analisi", "onboarding", "acquisizioni")},
    (TLS, "l'ascolto verifica l'autorità comune, il chiamante è provato sulle rotte"): None,
    (TLS, "nessuna lettura protetta riuscita con certificato e token validi"):
        {f"applicazione {k} senza certificato" for k in ("onboarding", "semantic", "udp", "ingestion")},
    (TLS, "nessuna lettura di servizio distingue il certificato"): {"legame token e certificato di authorization"},
    (TLS, "la distinta non la dichiara, il confronto usa 1.2 come soglia del collaudo"): {"versione TLS minima"},
    ("Token", "richiederebbe la chiave privata dell'emittente, provato solo con una chiave estranea"):
        {"emittente diverso con firma valida"},
    ("Token", "respinto con 403, ma il token differisce anche per attore e scope"):
        {"destinatario diverso, emesso da IAM, su MCP"},
    ("Token", "nessuna lettura ammessa da usare come confronto"): {"token non validi su Gateway"},
    ("Deposito e reti", "ascolto non dichiarato fuori dall'interfaccia locale"): {"porta host udp 68"},
    ("Segreti", "non lette, la prova copre registri, righe di comando e configurazione dei contenitori"):
        {"memoria dei processi e copie di sicurezza"},
    ("Percorso umano", "Installazione e rifiuti. Pratica visibile e lotto UDP esclusi"): {"percorso completo"}}


def declared(row):
    area, point, status, reason = row
    names = LIMITS.get((area, reason), ())
    return status == "non verificabile" and (names is None or point in names)


def diagnosis(value):
    # No guest free text, command lines, container names or exception messages.
    row = json.loads(value)
    lines = []
    refusal = ""
    for item in row["log"][-12:]:
        if item in REASONS:
            lines.append(REASONS[item])
        elif any(re.fullmatch(p, item) for p in (guest.POSITION, guest.POINT, guest.CONTEXT)):
            lines.append(item)
        elif re.fullmatch(guest.CODE, item):
            reason = item.removeprefix("Codice ")
            if reason in local_a2.ROUTE_DENIALS or diagnostics.code(reason):
                refusal = reason
                lines.append(item)
        elif item.startswith("fase:") and item[5:] in PHASES:
            refusal = ""
            lines.append("Fase "+item[5:])
    cause = diagnostics.code(row.get("code"))
    if cause in diagnostics.CATALOG:
        lines.append(diagnostics.CATALOG[cause][1])
    detail = row.get("detail")
    if diagnostics.public(detail):
        cause = diagnostics.code(detail) or detail
    return dict(**guest.closed_diagnosis(row), fase=row["phase"] if row["phase"] in PHASES else "preparazione",
                motivo=refusal or cause or REASONS.get(row["reason"], "verificare l'ultima fase"),
                giornale=lines, contenitori={k:v for k,v in row["containers"].items()
                                            if k in ROLES and v in CONTAINERS},
                spenti={k:[x for x in v if x in (*guest.STOP_CAUSES, "Servizio terminato")]
                        for k,v in row.get("stopped", {}).items() if k in ROLES})


def selection(args):
    fields = (args.repository, args.repository_id, args.environment_id, args.reviewer_id)
    if args.variante != "prova-actions":
        require(all(value is None for value in fields))
        return None
    require(all(fields))
    return dict(repository=args.repository, branch="main", repositoryId=args.repository_id,
                environmentId=args.environment_id, reviewerIds=args.reviewer_id)


def model(variant, deploy=None):
    from scripts.a5 import consegna, parametri
    lab = consegna.model()
    catalog = consegna.read(consegna.CATALOG_DEFAULTS)["example"]
    catalog.update(bridge="10.76.3.0/29", uplink="ens3", resolver="192.0.2.2", exclude_cidrs=["10.0.2.0/24"])
    if variant == "ricerca-esterna":
        from prova_generale import catalog_parameters
        # The rehearsal bridge overlaps the VM's own DNS peer.
        catalog = dict(catalog_parameters(), bridge=catalog["bridge"])
    actions = variant == "prova-actions"
    require(actions == (deploy is not None))
    production = actions or variant == "produzione-locale"
    p = parametri.template(consegna.normalized(lab), "produzione" if production else "laboratorio", catalog)
    if production:
        # Completare il modello ufficiale con i soli dati sintetici del banco.
        p.update({k:v for k,v in lab.items() if p[k] == ""})
        p["custode"] = guest.CUSTODIAN
        p["tls"].update(guest.SUPPLIED)
        if actions:
            require(deploy["repository"].casefold() != lab["deploy"]["repository"].casefold())
            p.update(deploy=deploy, runner=True, decisionRef="lab/D-254")
            p["liveCatalog"]["resolver"] = guest.PUBLIC_DNS
        else:
            p.update(runner=False, deploy=dict(lab["deploy"], repositoryId=2, environmentId=3, reviewerIds=[4]))
    p.update(address="10.0.2.15/24", dnsName="banco.vm.test")
    return consegna.normalized(p)


def parser():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--lavoro", type=Path, default=os.getenv("OUF_VM"))
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("immagine").add_argument("--motore", choices=MOTORS, default="qemu")
    create = commands.add_parser("crea")
    for sub in (commands.add_parser("modello"), create):
        sub.add_argument("--variante", choices=VARIANTS, default="laboratorio")
        sub.add_argument("--repository")
        sub.add_argument("--repository-id", type=int)
        sub.add_argument("--environment-id", type=int)
        sub.add_argument("--reviewer-id", type=int, action="append")
    commands.add_parser("prepara-azioni")
    media = create.add_mutually_exclusive_group(required=True)
    media.add_argument("--minima", action="store_true")
    media.add_argument("--consegna", type=Path)
    create.add_argument("--custode-sintetico", action="store_true", help="Solo QEMU isolato con dati del banco")
    create.add_argument("--switch", help="Hyper-V, switch interno dedicato")
    create.add_argument("--ram", type=int, help="MiB, multipli di 1024")
    create.add_argument("--disco", type=int, default=32, help="GiB virtuali")
    create.add_argument("--porta", type=int, default=2222)
    commands.add_parser("installa").add_argument("--stacca-durante", choices=PHASES)
    commands.add_parser("verifica").add_argument("--timeout", type=int, default=900)
    commands.add_parser("collaudo").add_argument("modo", nargs="?", choices=("leggi", "prova"), default="leggi")
    for name in ("riavvia", "stacca", "aggiorna", "ritorno", "copia", "stato", "diagnosi", "distruggi"):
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
    return dict(variante=enum("variant", VARIANTS),
                tagli=[x for x in s.get("cuts", []) if x in PHASES],
                custodeSintetico={k:v for k,v in s.get("votes", {}).items()
                                  if k in VOTES and re.fullmatch("[a-f0-9]{64}", v)},
                motore=enum("motor", MOTORS), prova=enum("mode", ("minima", "completa")),
                stato=enum("state", STATES), comando=enum("command", COMMANDS),
                esito=enum("result", ("ok", "errore", "attesa", "in-corso", "ssh", *ERRORS.values())),
                tentativi={k:v for k,v in s.get("tries", {}).items()
                           if k in ("ssh", *ERRORS.values()) and type(v) is int},
                riavvii=enum("reboots", (0, 1, 2)), faseInterrotta=enum("cutPhase", PHASES),
                staccoVerificato=s.get("recovered") is True,
                destinazioniCataloghi=enum("destinations", ("attesa", "ammesse")),
                aggiornamenti=enum("updates", ("taglio", "riavvio", "ritorno", "copia")),
                ordineAvvio=enum("order", ("diverso",)),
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
        require(16 <= args.disco <= 16384 and 1024 <= args.porta <= 65535)
        dns, root = "banco.vm.test", "-"
        deploy = selection(args)
        actions = deploy is not None
        if actions:
            require(not args.custode_sintetico and not args.switch)
        production = args.variante == "produzione-locale"
        research = args.variante == "ricerca-esterna"
        if production or research or actions or args.custode_sintetico:
            require(args.consegna and self.s["motor"] == "qemu")
            pin = hashlib.sha256((args.consegna/"SHA256SUMS").read_bytes()).hexdigest()
        if args.consegna:
            cfg = json.loads((args.consegna/"macchina.json").read_bytes())
            dns, root = cfg["dnsName"], cfg["paths"]["root"]
            self.s["catalogs"] = cfg.get("meaningVerification", False)
            require(re.fullmatch("[a-z0-9][a-z0-9.-]{1,62}[a-z0-9]", dns))
            require(re.fullmatch("/[A-Za-z0-9_./-]+", root) and ".." not in root.split("/"))
            if self.s["motor"] == "qemu":
                require(cfg["address"] == "10.0.2.15/24")
            if production or research or actions:
                from scripts.a5 import consegna
                p = consegna.parameters(args.consegna/consegna.PARAM)
                with open(os.devnull, "w") as quiet, redirect_stderr(quiet):
                    require(consegna.encode(p) == consegna.encode(model(args.variante, deploy)))
                if actions:
                    # Controllo A5 integrale, incluse rotte, a2Base, servizi, sorgenti e runner.
                    with open(os.devnull, "w") as quiet, redirect_stdout(quiet), redirect_stderr(quiet):
                        consegna.build(args.consegna.resolve())
                    require(self.s["catalogs"] is True and root == "/srv/"+p["generation"])
                    guest.actions_site(cfg, p, args.consegna)
                    self.s["deploy"] = deploy
            if production:
                guest.production_site(cfg, p, guest.read(args.consegna/"servizi.json"))
            elif research:
                from macchina_ricerca import configuration
                require(self.s["catalogs"] is True and cfg["custodian"] == "laboratorio"
                        and root == "/srv/"+p["generation"])
                configuration(guest.read(args.consegna/"ingressi/sito.json"), p)
            elif not actions:
                if args.custode_sintetico:
                    require(cfg["custodian"] == "laboratorio")
                params = args.consegna/"ingressi/parametri.json"
                if params.is_file():
                    from prova_catalogo import UPLINK
                    p = guest.read(params)
                    require(p["ambiente"] == "laboratorio" and p.get("liveCatalog", {}).get("uplink") != UPLINK)
        args.ram = args.ram or (3072 if args.minima else 16384)
        require(2048 <= args.ram <= 262144 and args.ram % 1024 == 0)
        if production or research or actions or args.custode_sintetico:
            self.s.update(synthetic=args.custode_sintetico, mediaPin=pin)
        self.s["variant"] = args.variante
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
            if s.get("variant") == "prova-actions":
                previous = s["boot"]
                s["boot"] = boot
                try:
                    require(self.action("riscontro-iam") == s["iamWitness"])
                finally:
                    s["boot"] = previous
            self.save(state="installazione", boot=boot, cutPhase=s["target"],
                      cuts=[*s.get("cuts", []), s["target"]], target=None)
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
        actions = s.get("variant") == "prova-actions"
        if actions:
            require(s.get("prepared") and (phase is None or phase == "iam" and s["state"] == "installazione"))
        if s["state"] == "pronta":
            require(s["mode"] != "minima" or phase in (None, "deposito"))
            self.save(state="installazione", target=phase)
        if phase and not s["target"]:
            require(s["mode"] == "completa" and phase not in s.get("cuts", []))
            if not actions:
                self.save(target=phase)
        require(not phase or not s["target"] or phase == s["target"])
        target = s["target"] or phase
        if actions and target:
            witness = self.action("riscontro-iam")
            require(re.fullmatch("[a-f0-9]{64}", witness) and s.get("iamWitness", witness) == witness)
            self.save(iamWitness=witness, target=target)
        code, value = self.vm.ssh("installa", phase=target or "-", cut=self.cut if target else None,
                                  timeout=9500 if actions and not target else 7200)
        if s["state"] == "spenta":
            self.recover()
            return 0
        if code == 255 and (s.get("synthetic") or actions):
            # SSH transport failure. No vote, cut or progress inferred.
            return 75
        if code == 75:
            if value and s.get("synthetic"):
                label, name, pin = value.split()
                require(label == "APPROVATO" and name in VOTES and re.fullmatch("[a-f0-9]{64}", pin))
                votes = s.setdefault("votes", {})
                require(votes.setdefault(name, pin) == pin)
            return 75
        require(code == 0 and not target)
        if s.get("synthetic"):
            require(set(s.get("votes", {})) == VOTES)
        self.save(state="verifica")
        return 0

    def verify(self, timeout):
        s = self.s
        require(timeout > 0)
        s.pop("destinations", None)
        s["tries"] = {}
        deadline = time.monotonic() + timeout
        while True:
            phase = "aggiornata" if s.get("event") == "aggiorna" or s.get("updates") else "-"
            code, value = self.vm.ssh("verifica", phase=phase, timeout=min(300, max(1, deadline-time.monotonic())) if s.get("synthetic") else min(timeout, 300))
            late = code == 0 and value.endswith(" fuori-ordine")
            value = value.removesuffix(" fuori-ordine") if late else value
            if code == 0 and s.get("variant") in ("ricerca-esterna", "prova-actions") and value.split()[2:] == ["attesa"]:
                code = 39
            if code == 0:
                digest, uptime, *states = value.split()
                require(states in (["attesa"], ["ammesse"]) if s.get("catalogs") else not states)
                require(re.fullmatch("[a-f0-9]{64}", digest))
                updating = s.get("event") == "aggiorna" and not s.get("updates")
                copied = s.get("event") == "copia" and s.get("updates") == "ritorno"
                require((digest != s.get("digest", digest)) == (updating or copied))
                seconds = float(uptime)
                require(math.isfinite(seconds) and seconds >= 0)
                require(not s.get("synthetic") or not s["reboots"] or seconds <= timeout)
                recovered = s.get("event") in ("stacca", "aggiorna", "copia")
                if copied:
                    s["updates"] = "copia"
                elif updating:
                    s["updates"] = "taglio"
                elif s.get("updates") == "taglio" and s.get("event") == "riavvia":
                    s["updates"] = "riavvio"
                label = "stacco" if recovered else ("riavvio"+str(s["reboots"]) if s["reboots"] else "installazione")
                s["seconds"].setdefault(label, seconds)
                self.save(state="verificata", digest=digest, destinations=states[0] if states else "-",
                          recovered=recovered or bool(s.get("recovered")), order="diverso" if late else s.get("order", "-"))
                return 0
            # The last try is often cut by the deadline: keep what the others found.
            reason = ERRORS.get(code, "ssh")
            s["tries"][reason] = s["tries"].get(reason, 0)+1
            self.save(result=reason)
            if time.monotonic() >= deadline or code not in (*ERRORS, 255):
                return 75 if code == 38 else 2
            time.sleep(3)

    def action(self, command, **options):
        rc, value = self.vm.ssh(command, **options)
        if rc:
            point, _, reason = value.partition(" Codice ")
            if re.fullmatch(guest.POSITION, point):
                self.save(position=point, reason=diagnostics.code(reason))
            raise ValueError()
        return value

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
                require(state == "avvio" and args.minima == (s["mode"] == "minima")
                        and args.variante == s.get("variant", "laboratorio")
                        and args.custode_sintetico == s.get("synthetic", False)
                        and selection(args) == s.get("deploy"))
            self.save(state="pronta", boot=self.vm.boot())
        elif state in ("spenta", "attesa"):
            require(cmd == s["event"])
            self.recover()
        elif cmd == "prepara-azioni":
            require(state == "pronta" and s.get("variant") == "prova-actions")
            self.action(cmd, timeout=3600)
            self.save(prepared=True)
        elif cmd == "installa":
            require(state in ("pronta", "installazione"))
            return self.install(args.stacca_durante)
        elif cmd == "verifica":
            require(state in ("verifica", "verificata"))
            return self.verify(args.timeout)
        elif cmd == "collaudo":
            require(state == "verificata" and s["mode"] == "completa")
            probing = args.modo == "prova"
            code, value = self.vm.ssh("collaudo", "prova", timeout=2760) if probing else self.vm.ssh("collaudo", timeout=350)
            if code == 255:
                return 75
            require(code in (0, 2, 3, 75))
            doc = json.loads(value)
            counts = doc["conteggi"]
            require(type(counts) is list and len(counts) == 9 and all(
                type(row) is list and len(row) == 3 and all(type(n) is int and 0 <= n < 1000000 for n in row)
                for row in counts))
            if probing and any(r[2] for r in counts) and not any(r[1] for r in counts):
                require(code == (75 if doc["attese"] else 3 if doc["incomplete"] else 0))
            else:
                require(code in ((2,) if any(r[1] for r in counts) else
                                 (3, 75) if any(r[2] for r in counts) else (0,)))
            require(any(sum(row) for row in counts))
            areas = ("Distinta", "Ruoli e permessi", "Rotte", "Certificati", "Grant database",
                     "Token", "Deposito e reti", "Segreti", "Percorso umano")
            self.audit = {area: dict(conformi=a, difformi=b, nonVerificabili=c)
                          for area, (a, b, c) in zip(areas, counts, strict=True)}
            if probing:
                left = {k: doc[k] for k in ("attese", "incomplete")}
                require(all(type(n) is int and 0 <= n < 1000000 for n in left.values()))
                self.audit.update(left)
            # Constant messages and declared names, readable only for the invented site.
            if s.get("synthetic"):
                require(all(type(row) is list and len(row) == 4 and row[0] in areas
                            and row[2] in ("difforme", "non verificabile")
                            and all(type(t) is str and len(t) <= 300 and t.isprintable() for t in row)
                            for row in doc["righe"]))
                self.audit["righe"] = [" · ".join(row) for row in doc["righe"]]
                if probing and code == 3:
                    left["estranee"] = sorted({" · ".join(row) for row in doc["righe"] if not declared(row)})
                    self.audit.update(left)
                    if not left["estranee"]:
                        return 0
            if code == 2:
                self.save(result="errore")
            return code
        elif cmd in ("aggiorna", "ritorno", "copia"):
            require(state == "verificata" and s.get("synthetic") and s["mode"] == "completa"
                    and s.get("variant", "laboratorio") == "laboratorio")
            if cmd == "aggiorna":
                require(not s["reboots"] and "nonce" not in s)
                self.save(nonce=uuid.uuid4().hex)
                self.action(cmd, cut=self.cut, timeout=1140)
                require(s["state"] == "spenta")
                self.recover()
            else:
                require(s.get("updates") == ("riavvio" if cmd == "ritorno" else "ritorno"))
                if cmd == "copia":
                    self.action(cmd, cut=self.cut, timeout=2700)
                    require(s["state"] == "spenta")
                    self.recover()
                else:
                    require(self.action(cmd, timeout=660) == "OK")
                    self.save(updates=cmd)
        elif cmd == "riavvia":
            require(state == "verificata" and s["reboots"] < 2)
            self.save(state="attesa", event=cmd, past=[*s.get("past", []), s["boot"]])
            require(self.vm.ssh("reboot")[0] in (0, 255))
            self.recover()
        elif cmd == "stacca":
            require(state == "verificata" and s["reboots"] == 2 and not s["recovered"])
            self.save(nonce=uuid.uuid4().hex)
            try:
                self.action("scrivi", cut=self.cut)
            finally:
                if s["state"] == "verificata":
                    s.pop("nonce")
                    self.save()
            require(s["state"] == "spenta")
            self.recover()
        else:
            raise ValueError()
        return 0


def action_diagnosis(bench, summary):
    point = bench.s.get("position", "")
    if re.fullmatch(guest.POSITION, point):
        summary.update(posizione=point, motivo=diagnostics.code(bench.s.get("reason")) or "Errore nella macchina ospite")


def installation_diagnosis(bench, summary):
    if summary["comando"] == "installa" and (bench.s.get("synthetic") or bench.s.get("variant") == "prova-actions") and "boot" in bench.s:
        try:
            rc, value = bench.vm.ssh("diagnosi", timeout=30)
            if rc == 0:
                summary.update(diagnosis(value))
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            pass  # Conservare comunque il risultato del comando originale.


def main(argv=None, engines=MOTORS):
    args = parser().parse_args(argv)
    bench = None
    try:
        if args.command == "modello":
            from scripts.a5 import consegna
            print(consegna.encode(model(args.variante, selection(args))).decode(), end="")
            return 0
        require(args.lavoro)
        work = args.lavoro.resolve()
        with locked(work):
            bench = Bench(work, getattr(args, "motore", "qemu"), engines)
            if args.command == "stato":
                print(json.dumps(report(bench.s)))
                return 0
            if args.command == "diagnosi":
                summary = report(bench.s)
                if (bench.s.get("synthetic") or bench.s.get("variant") == "prova-actions") and "boot" in bench.s:
                    try:
                        rc, value = bench.vm.ssh("diagnosi", timeout=30)
                        require(rc == 0)
                        summary.update(diagnosis(value))
                        if summary["comando"] == "verifica" and summary["esito"] != "ok":
                            summary["motivo"] = "Verifica fallita o oltre il limite, controllo " + summary["esito"]
                    except Exception:
                        summary["motivo"] = "Diagnosi guest non disponibile via SSH"
                action_diagnosis(bench, summary)
                print(json.dumps(summary))
                return 0
            bench.save(command=args.command, result="in-corso", position="", reason="")
            try:
                code = bench.execute(args)
                if code != 75 or bench.s["result"] != ERRORS[38]:
                    bench.save(result={0: "ok", 75: "attesa"}.get(code, bench.s["result"]))
            except Exception:
                bench.save(result="errore")
                raise
            summary = report(bench.s)
            if (args.command == "installa" and code == 75 and bench.s.get("variant") == "produzione-locale"
                    and not bench.s["synthetic"]):
                summary["motivo"] = "Consultare /var/lib/prova977/installazione.log nel guest. Custodia manuale."
            if code == 75 and summary["esito"] == ERRORS[38]:
                summary.update(esito="attesa", motivo=ERRORS[38])
            if code:
                installation_diagnosis(bench, summary)
            if args.command == "collaudo" and hasattr(bench, "audit"):
                summary["collaudo"] = bench.audit
            print(json.dumps(summary))
            return code
    except Exception as exc:
        summary = dict(comando=args.command, esito="errore") if bench is None else report(bench.s)
        summary["motivo"] = diagnostics.reason(exc)
        if bench is not None:
            installation_diagnosis(bench, summary)
            action_diagnosis(bench, summary)
        print(json.dumps(summary))
        return 2


if __name__ == "__main__":
    sys.exit(main())
