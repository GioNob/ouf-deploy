"""D-238. Da machine.py alle ricevute D-213. Solo input locali del custode."""
import contextlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(REPO))

from scripts.a5 import diagnostics, machine as m
from scripts.a5.machine import Stop, require, seed
from tools.module_release import contract
from tools.platform_restart import profile
from tools.row_model_profiles import load
from tools.site_profile import access, d213, foundation as base, ontopia, ontopia_refresh, recovery, runner, window

A2 = Path("/opt/ouf-a2")
UNITS = recovery.UNITS
CERT = recovery.COMMANDS/"ouf-certificati"
INSTALL = REPO/"scripts/install-ouf-a2.py"
EXTERNAL_STEPS = ("distinta", "deposito", "certificati", "iam", "materiali", "etcd", "gateway",
         "proxy", "control", "a2", "runner", "banche", "moduli", "lettori", "catalogo", "apertura", "avvio", "salute")

# A2 takes a snapshot of the private Gateway before creating the cluster.
# Only the managed issuer needs the database and only token producers need the issuer.
STEPS = ("distinta", "deposito", "certificati", "materiali", "etcd", "gateway", "a2", "runner",
         "banche", "iam", "proxy", "control", "moduli", "lettori", "catalogo", "apertura", "avvio", "salute")


def materials(host):
    from tools.site_profile import control
    from scripts.a5 import evidence
    gateway = Path(host.cfg["sources"]["gateway"])
    # Create both directories before the read-only mount and the first token renewal.
    if "certificateSettings" in host.site["access"]:
        name = "ouf-"+host.site["access"]["installationId"]+"-certificates.conf"
        path = host.draft/name
        require(ontopia.file_hash(path) == load(host.draft/"d213.json")["access"]["files"][name],
                "Directory dei certificati discordanti")
        run("systemd-tmpfiles", "--create", path)
    if "liveCatalog" in host.site:
        root = host.root/"meaning-tokens"
        root.mkdir(mode=0o700, exist_ok=True)
        seed.trusted(root)
        os.chown(root, 0, host.site["access"]["certificates"]["gateway"]["uid"])
        root.chmod(0o750)
    base.provision(host.root, gateway, host.draft, host.issue)
    control.prepare(host.site, gateway, host.work, host.issue)
    evidence.prepare(host, load(host.draft/"d213.json"))
    timers = sorted(p.name for p in host.draft.glob("ouf-*-tokens-*.timer"))
    require(timers, "Controllare i produttori dei token")
    return timers


def catalog_timer(host):
    """Schedule local reconciliation only. No listener or remote probe on the boot path."""
    from tools.ontopia_egress import live
    from tools.site_profile import catalogues
    config = catalogues.configuration(host.site)
    directory = live.REQUEST.parent
    directory.mkdir(mode=0o700, exist_ok=True)
    seed.trusted(directory)
    m.private_directory(directory)
    g = config["gateway"]
    require(Path(g["oidcEnv"]) == directory/"oidc.env", "Percorso OIDC cataloghi")
    credential = host.root/"clients/gateway"
    m.checked_file(credential, mode=0o400)
    base.put(directory/"oidc.env", b"CATALOG_OIDC="+credential.read_bytes()+b"\n")
    base.put(live.REQUEST, host.site["liveCatalog"].encode())
    install_units(live.units(Path(host.cfg["sources"]["gateway"])))
    enabled(live.TIMER)


def steps(host):
    if getattr(host, "c", {}).get("iamKind") == "existing-iam":
        return (*EXTERNAL_STEPS[:-2], "caddy", "avvio", "salute") if "tls" in getattr(host, "cfg", {}) else EXTERNAL_STEPS
    if "tls" in getattr(host, "cfg", {}):
        return (*STEPS[:-2], "caddy", "avvio", "salute")
    return STEPS


def model(edge=False):
    cfg = dict(machine="", site="", policy="", snapshot="", a2Base="", routes="", semanticService="",
                sources=dict(onboarding="", mcp="", gateway=""),
                images=dict(apisix="", etcd="", m8="", keycloak="", control=""),
                addresses=dict(gateway="", public="", etcd="", iam=""),
                runner=dict(archive="", tokenFile="", label="", unit=""),
                iam=dict(callback="", admin="", profile="", snapshot="", receipt=""))
    if edge:
        from scripts.a5.tls_pubblico import MODEL
        cfg["images"]["caddy"] = cfg["addresses"]["caddy"] = ""
        cfg["tls"] = dict(MODEL, ambiente="")
    return cfg


def parameters(cfg):
    errors = []
    def check(obj, spec, prefix):
        if not isinstance(obj, dict):
            obj = {}
        for k, item in spec.items():
            name = prefix+k
            if isinstance(item, dict):
                check(obj.get(k), item, name+".")
            elif not isinstance(obj.get(k), str) or (not obj[k] and prefix not in ("iam.", "tls.")
                     and name not in ("images.keycloak", "addresses.iam")):
                errors.append("Compilare "+name)
        if obj.keys() - spec.keys():
            errors.append("Eliminare i campi non previsti in "+(prefix or "parametri"))
    spec = model(edge=isinstance(cfg, dict) and "tls" in cfg)
    if isinstance(cfg, dict) and "smtp" in cfg:
        from tools.site_health import monitor
        if cfg["smtp"] != {}:
            try:
                monitor.validate_mail(cfg["smtp"])
            except ValueError as exc:
                errors.append(str(exc))
        cfg = {k:v for k,v in cfg.items() if k != "smtp"}
    if isinstance(cfg, dict) and "backupNightly" in cfg:
        if type(cfg["backupNightly"]) is not bool or cfg["backupNightly"] and not cfg.get("backupRecipient"):
            errors.append("backupNightly richiede un booleano e, se attivo, backupRecipient")
        cfg = {k:v for k,v in cfg.items() if k != "backupNightly"}
    if isinstance(cfg, dict) and "backupRecipient" in cfg:
        from scripts.a5.ripristina import RECIPIENT
        key = cfg["backupRecipient"]
        if not isinstance(key, str) or key and not re.fullmatch(RECIPIENT, key):
            errors.append("Verificare la chiave pubblica backupRecipient")
        cfg = {k:v for k,v in cfg.items() if k != "backupRecipient"}
    if isinstance(cfg, dict) and isinstance(cfg.get("runner"),dict) and cfg["runner"].get("mode") == "locale":
        r = cfg["runner"]
        if (r.keys() != {"mode","ambiente","custode","windowHours","label","unit"}
                or r.get("ambiente") not in ("laboratorio", "produzione")
                or not m.matches(r"[a-z_][a-z0-9_-]{0,31}", r.get("custode"))
                or (r["ambiente"] == "laboratorio") != (r["custode"] == "laboratorio")
                or type(r.get("windowHours")) is not int or r["windowHours"] <= 0):
            errors.append("Senza runner serve un custode nominativo in produzione, laboratorio solo nella prova isolata")
        cfg = dict(cfg, runner={k:r.get(k) for k in ("label","unit")})
        spec["runner"] = dict(label="", unit="")
    check(cfg, spec, "")
    if "tls" in spec and not errors:
        from scripts.a5 import tls_pubblico
        settings = dict(cfg["tls"])
        env = settings.pop("ambiente")
        try:
            require(env in ("laboratorio", "produzione") and settings["profilo"] in ("acme", "catena-fornita")
                    and settings["api"] and settings["iam"] and
                    tls_pubblico.options(dict(tls=settings, ambiente=env)) == settings, "Profilo TLS non valido")
        except (ValueError, Stop):
            errors.append("Profilo TLS non valido")
    return errors


def journal_state(host):
    state = host.state if host.state is not None else dict(plan=host.plan, done={}, pending=None)
    require(state.get("plan") == host.plan, "Piano o macchina cambiati. Ripristinare gli input approvati")
    done = state["done"]
    require(isinstance(done, dict) and set(done) == set(steps(host)[:len(done)]) and
            (state["pending"] is None or steps(host)[len(done):][:1] == (state["pending"],)),
            "Giornale incoerente. Verificare la sequenza e le ricevute")
    return state


def converge(host, apply):
    state = journal_state(host)
    done = state["done"]
    errors = host.preflight()
    if errors:
        raise diagnostics.ServiceChecks(errors)
    if apply:
        host.state = state
        for step in steps(host):
            print("Fase", step, flush=True)
            if step not in done:
                state["pending"] = step
                host.save(state)
            try:
                value = host.reconcile(step, done.get(step))
            except Exception as exc:
                exc.a5_phase = step
                raise
            if value is None:
                raise TimeoutError
            if step in done:
                require(done[step] == value, "Esito cambiato. Controllare la fase "+step)
            else:
                done[step] = value
                state["pending"] = None
                host.save(state)
    return list(steps(host)[len(done):])


def trusted(raw):
    require(m.matches(r"/[A-Za-z0-9_./@+-]+", raw) and ".." not in raw.split("/"),
            "Indicare un percorso assoluto canonico")
    path = Path(raw)
    require(str(path) == raw, "Correggere il percorso non canonico")
    seed.trusted(path)
    return path


def private(raw):
    path = trusted(raw)
    m.checked_file(path, mode=0o600)
    return m.parse(path.read_bytes())


def run(*args, timeout=180, wait=False, env=None):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, env=env or seed.ENV, cwd="/")
    if p.returncode and INSTALL in args:
        diagnostics.check_child(p, a2=True)
    if p.returncode and args[0] == "systemctl" and args[1] in ("start", "enable", "is-enabled", "is-active"):
        unit_status(args[-1], refused=True)
    if p.returncode and wait and args[0] == "docker" and args[3:4] == ("create",):
        diagnostics.container_refused(p.stderr)
    if p.returncode == 75 or (p.returncode and wait):
        raise TimeoutError
    require(not p.returncode, "Comando non riuscito. Controllare "+Path(args[0]).name+" e il profilo della fase")
    return p.stdout.decode().strip()


def token_identity(path):
    info = path.stat()
    return [str(n) for n in (info.st_dev, info.st_ino, info.st_mtime_ns)]


def retire(path, record):
    if path.exists() and record.exists() and token_identity(path) == load(record):
        path.unlink()
        profile.sync_dir(path.parent)


@contextlib.contextmanager
def consumption(path, record):
    profile.save(record, token_identity(path))
    try:
        yield
    finally:
        retire(path, record)


def runner_command(c, a2, r, uid, body):
    home = c["paths"]["runner"]
    return ["systemd-run", "--quiet", "--collect", "--expand-environment=no", "--unit="+r["unit"],
            "--uid="+c["runnerAccount"], "--working-directory="+home, "--property=LimitCORE=0",
            "--property=Type=notify", "--property=NotifyAccess=all", "--property=TimeoutStartSec=5min",
            "--property=StandardInput=file:"+r["tokenFile"], "--property=StandardOutput=null",
            "--property=StandardError=null", "--property=PrivateTmp=yes", "--property=UMask=0077",
            f"--property=TemporaryFileSystem={home}:rw,noswap,mode=0700,uid={uid}",
            "/bin/bash", "-c", body, "bootstrap-runner", c["runnerAccount"], a2["repository"],
            r["unit"], a2["runnerName"], r["label"], home, r["archive"]]


def install_executor(batch, approvals):
    target = batch/"a2.json"
    cmd = [sys.executable, "-I", "-B", INSTALL]
    def plan():
        return json.loads(run(*cmd, "plan", target))
    current = plan()
    if not all(row["action"] == "unchanged" for row in current["files"].values()):
        pin = current["planSha256"]
        require(m.matches(contract.SHA, pin), "Piano A2 non valido")
        approval = approvals/("a2-"+batch.name+".sha256")
        if not approval.exists():
            print("Verificare il piano A2", target, "e depositare", pin, "in", approval)
            raise TimeoutError
        m.checked_file(approval, mode=0o600)
        require(approval.read_text().strip() == pin, "Piano A2 diverso. Riesaminare il piano corrente")
        run(*cmd, "apply", target, "--plan-sha256", pin)
        require(all(row["action"] == "unchanged" for row in plan()["files"].values()), "Verificare installazione A2")
    require(load(A2/"profile.json") == load(target), "Riconciliare il profilo A2 installato")
    return contract.digest(load(target))


class ProbeFailed(Stop):
    """The last oneshot failed. Its timer can still produce a new result."""


def unit_status(name, *, refused=False, require_enabled=False, probe=False):
    """Un'unica lettura anche se enable/start è fallito. Mai StatusText o journal."""
    if not re.fullmatch(diagnostics.UNIT_NAME, name):
        raise Stop("Stato systemd non disponibile")
    keys = "ActiveState,SubState,Result,ExecMainStatus,NRestarts,UnitFileState"
    result = subprocess.run(["systemctl", "show", "--property="+keys, name], capture_output=True,
                            timeout=15, env=seed.ENV, stdin=subprocess.DEVNULL)
    fields = dict(line.split("=", 1) for line in result.stdout.decode(errors="replace").splitlines() if "=" in line)
    def field(key, allowed):
        value = fields.get(key)
        return value if value in allowed else "-"
    def number(key, digits):
        value = fields.get(key, "")
        return value if re.fullmatch(r"[0-9]{1,"+str(digits)+"}", value) else "-"
    state = field("ActiveState", diagnostics.STATES)
    sub = field("SubState", diagnostics.SUBSTATES)
    outcome = field("Result", diagnostics.RESULTS)
    status = number("ExecMainStatus", 3)
    count = number("NRestarts", 10)
    disabled = require_enabled and fields.get("UnitFileState") != "enabled"
    restarting = sub in ("auto-restart", "auto-restart-queued")
    if outcome == "start-limit-hit" or (restarting or state == "failed") and count not in ("0", "-"):
        reason = "fallisce a ripetizione"
    elif state == "failed" or restarting or outcome not in ("-", "success") and state != "active":
        reason = "fallita"
    elif probe and not result.returncode:
        # Servizio oneshot del timer. Inattivo dopo l'esecuzione è normale.
        return
    elif state == "activating":
        reason = "sta partendo"
    elif disabled:
        reason = "non abilitata"
    elif state == "active" and not refused and not result.returncode:
        return
    else:
        reason = "non attiva"
    error = TimeoutError if reason == "sta partendo" else Stop
    if probe and not result.returncode and state == "failed" and outcome in ("exit-code", "timeout"):
        error = ProbeFailed
    raise error(f"Unità {name} {reason} ActiveState={state} SubState={sub} Result={outcome} "
                f"ExecMainStatus={status} NRestarts={count}")


def enabled(name):
    run("systemctl", "enable", "--now", name, wait=True)
    unit_status(name, require_enabled=True)


def start_timer(name):
    run("systemctl", "start", name, wait=True)
    unit_status(name)


def clocked(path):
    """The certificate journal keeps clock readings with decimals. The contract reader refuses them."""
    return json.loads(path.read_bytes())


def install_units(files):
    for path, data in files.items():
        seed.trusted(path.parent)
        mode = 0o644 if path.parent == UNITS else 0o700
        base.put(path, data, mode=mode)
        m.checked_file(path, mode=mode)
    run("systemctl", "daemon-reload")
    for path in files:
        if path.parent == UNITS and "@" not in path.name:
            def prop(key):
                return run("systemctl", "show", "-p", key, "--value", path.name)
            require(prop("FragmentPath") == str(path) and not prop("DropInPaths")
                    and prop("NeedDaemonReload") == "no", "Controllare unità e override di "+path.name)


def bootstrap_state(host, plan):
    """Check the THS client independently of the HUMAN vote."""
    from tools.site_profile.authorization import BOOT_CLIENT
    from scripts.a5.ingresso import Identity
    external = host.c["iamKind"] == "existing-iam"
    try:
        token = (Path(host.c["iamClients"])/"lettura.json").as_posix() if external else None
        session = Identity(host, token)
        try:
            require(session.issuer == plan["issuer"], "Issuer del bootstrap diverso")
            return read_bootstrap(session, plan["clients"][BOOT_CLIENT])
        finally:
            session.http.close()
    except Exception:
        if external:
            print("Verificare clientDir/lettura.json root 0600, scadenza, TLS e lettura di client, scope e sessioni THS",
                  file=sys.stderr)
        raise


def read_bootstrap(session, name):
    from urllib.parse import quote
    from tools.row_model_profiles import uuid
    from tools.site_profile.authorization import BOOT
    clients = session.admin("clients?clientId="+quote(name,safe="")).json()
    if not clients:
        raise TimeoutError
    client, = clients
    require(client["clientId"] == name, "Client THS diverso")
    prefix = "clients/"+uuid(client["id"])+"/"
    temporary = False
    for group in ("default", "optional"):
        scopes = session.admin(prefix+group+"-client-scopes").json()
        require(isinstance(scopes, list), "Scope THS non verificabili")
        if any(s["name"] == BOOT for s in scopes):
            temporary = True
    sessions = session.admin(prefix+"user-sessions?max=1").json()
    require(isinstance(sessions, list), "Sessioni THS non verificabili")
    return temporary, not temporary and not sessions


class Host:
    def __init__(self, cfg):
        self.cfg = cfg
        self.errors = []
        self.waits = []
        self.inputs = {}
        for k in ("machine", "site", "policy", "a2Base", "routes"):
            self.check(k, "Leggere "+k+" da un JSON root 0600", lambda: self.inputs.update({k:private(cfg[k])}))
        self.c = self.inputs.get("machine") if isinstance(self.inputs.get("machine"),dict) else {}
        self.site = self.inputs.get("site") if isinstance(self.inputs.get("site"),dict) else {}
        self.a2 = self.inputs.get("a2Base", {})
        self.r = cfg["runner"]
        self.local = self.r.get("mode") == "locale"
        self.check("macchina", "Controllare la consegna di machine.py", self.machine)
        if self.c.get("iamKind") == "existing-iam":
            for key in ("profile","snapshot","receipt"):
                self.check("IAM "+key, "Controllare IAM "+key,
                    lambda: self.inputs.update({"iam-"+key:private(cfg["iam"][key])}))
        self.state = None
        self.plan = None
        if hasattr(self, "root") and isinstance(self.inputs.get("site"),dict):
            self.work = self.root/"servizi"
            self.draft = self.work/"draft"
            self.created = self.work/"created"
            self.live = self.work/"live"
            self.journal = self.root/"journal/servizi.json"
            if self.journal.exists():
                self.state = seed.private_record(self.journal)
            self.plan = contract.digest([self.owner, cfg, self.inputs])

    def check(self, component, message, fn):
        try:
            fn()
        except Exception as exc:
            wait = diagnostics.transient(exc)
            target = self.waits if wait else self.errors
            target.append(diagnostics.service_check(component, message, exc, wait))

    def machine(self):
        m.validate(self.c)
        host = m.Host(self.c)
        state = host.state
        self.owner = seed.digest(seed.canonical([host.machine, self.c]))
        require(state["plan"] == self.owner and state["pending"] is None and set(state["done"]) == set(m.STEPS),
                "Terminare prima la preparazione A5")
        self.machine_done = state["done"]
        self.root = host.root
        self.ca = host.ca

    def bindings(self):
        s, c = self.site, self.c
        a, pg = s["access"], s["postgres"]
        storage = a["storage"]
        net = c["network"]
        require(c.get("meaningVerification", False) == ("liveCatalog" in s), "Verifica privata dei termini incoerente")
        require(all(s[k] == c[k] for k in ("domain","iamHost")) and s["root"] == str(self.root)
                and a["iamKind"] == c["iamKind"] and storage["generation"] == c["generation"]
                and a["installationId"] == c["generation"] and pg["network"] == net
                and pg["subnet"] == c["networks"][net] and storage["subnet"] == c["networks"][storage["renewal"]["network"]]
                and storage["networkId"] == self.machine_done["reti"][storage["renewal"]["network"]]
                and s["origin"].keys() == {"image","networkId"}
                and s["origin"]["networkId"] == self.machine_done["reti"][net]
                and storage["previous"] == {"absent":True} and storage["previous"]["absent"] is True
                and not (s.keys() & {"r3","semanticR3","instanceReceipt","bootstrapReceipts","returnProof","approved"})
                and not any(k.startswith("r3") for k in a["certificates"]), "Usare la consegna senza predecessori")
        require(Path(self.cfg["site"]).parent == self.root/"inbox" and
                Path(storage["root"]).parent == self.root, "Correggere inbox e radice del deposito")
        require(s["dockerSocket"] == self.a2["socket"] == self.a2["gateway"]["dockerSocket"]
                and Path(s["dockerSocket"]).resolve() == Path("/run/docker.sock"), "Usare il motore locale A5")
        require(self.a2["gateway"]["container"] == c["generation"]+"-gateway"
                and self.a2["gateway"]["keyFile"] == str(self.work/"admin")
                and ipaddress.ip_address(self.a2["gateway"]["host"]).is_loopback
                and self.a2["gateway"]["adminPath"] == "/apisix/admin", "Correggere la gestione APISIX")
        require(self.a2["gateway"]["source"] == {k:a["gateway"]["ci"][k] for k in ("repository","workflow")}
                and self.a2["gateway"]["host"].count(".") == 3,
                "Allineare la provenienza Gateway e usare il loopback IPv4")
        require(set(s["modules"]) == set(d213.MODULES) and s["recovery"].keys() == recovery.a5_keys(self.cfg),
                "Verificare moduli, limiti e servizi del profilo TLS")

        require(s["access"]["control"]["image"] == self.cfg["images"]["control"]
                and "control" in s["access"]["pins"], "Identità del controllo Gateway")

    def networks(self):
        cfg, c, site = self.cfg, self.c, self.site
        storage = site["access"]["storage"]
        deposit = storage["renewal"]["network"]
        etcd = site["recovery"]["etcd"]["network"]
        require(len({c["network"], etcd, deposit}) == len(c["networks"]) == 3
                and c["networks"][deposit] == storage["subnet"], "Separare le tre reti interne")
        for name, subnet in c["networks"].items():
            net, = json.loads(self.docker("network","inspect",name))
            members = set()
            if self.state and ("distinta" in self.state["done"]):
                draft = load(self.draft/"d213.json")
                require(contract.digest(draft) == self.state["done"]["distinta"], "Verificare il pin D-213")
                for role, item in draft["recovery"]["services"].items():
                    if name == item.get("network", c["network"]) or (
                            role == "gateway" and name == etcd) or (
                            role in ("onboarding", "udp") and name == deposit):
                        members.add(item["name"])
                if "liveCatalog" in site and name == c["network"]:
                    from tools.ontopia_egress.private_bridge import GW
                    members.add(GW)
            require(m.inspect_network(net, name, subnet, self.owner, members=members) == self.machine_done["reti"][name],
                    "Rete sostituita "+name)

        from tools.site_profile.evidence import profiles
        ips = [*(r["ip"] for r in profiles(site).values()), site["access"]["m8Ip"], site["access"]["control"]["ip"],
               *(row["ip"] for row in site["modules"].values()), *filter(None,cfg["addresses"].values())]
        private = [storage["ip"], *(d213.storage_endpoint(storage, role, row["name"])["ipv4"]
                                    for role, row in storage["renewal"]["clients"].items())]
        if "liveCatalog" in site:
            from tools.site_profile import catalogues
            ips.append(catalogues.configuration(site)["gateway"]["address"])
        ips.extend(private)
        if c["iamKind"] == "keycloak-ouf":
            require(cfg["addresses"]["iam"] == d213.database_roles(site)["databaseClients"]["iam"],
                    "Indirizzo IAM diverso dal profilo PostgreSQL")
        require(len(set(ips)) == len(ips), "Separare gli indirizzi dei servizi")
        for ip in ips:
            network = deposit if ip in private else etcd if ip == cfg["addresses"]["etcd"] else c["network"]
            subnet = ipaddress.ip_network(c["networks"][network])
            require(ipaddress.ip_address(ip) in subnet and ip not in (str(subnet[0]),str(subnet[1]),str(subnet[-1])),
                    "Scegliere indirizzi liberi nelle reti preparate")

    def installed_routes(self):
        # Keep the original A5 plan immutable. Only a completed installation
        # can follow a distributor revision already approved and installed by A2.
        if journal_state(self)["done"].keys() != set(steps(self)):
            return
        policy = private(str(A2/"profile.json"))
        from tools.module_release.aggiorna import realign
        base = dict(self.a2, commit=policy["commit"])
        realign(policy, self.a2, base)
        require(self.inputs["routes"]["deployCommit"] == self.a2["commit"],
                "Verificare le rotte della consegna iniziale")
        self.a2 = base
        self.inputs = dict(self.inputs, routes=dict(self.inputs["routes"],deployCommit=base["commit"]))

    def routing(self):
        a2, r = self.a2, self.r
        require(not self.local or self.c["custodian"] == self.r["custode"],
                "Verificare il custode locale")
        runner.binding(dict(self.c, runnerName=a2["runnerName"], runnerRepository=a2["repository"],
                            runnerLabel=r["label"], runnerUnit=r["unit"]))
        routes = self.inputs["routes"]
        require(routes["contract"] == "ouf.install-routes.v1" and routes["repository"] == a2["repository"]
                and routes["deployCommit"] == a2["commit"] and a2["runner"] == self.c["runnerAccount"]
                and [h["runnerSha256"] for h in routes["hosts"] if h["label"] == r["label"]]
                == [seed.digest(a2["runnerName"].encode())]
                and sorted(v for h in routes["hosts"] for v in h["instances"].values()) == sorted(d213.MODULES),
                "Allineare runner e instradamento dei moduli al commit A2")
        seed.trusted(REPO)
        require(run("git","-C",REPO,"rev-parse","HEAD") == a2["commit"], "Usare la revisione A2 approvata")
        require(not run("git","-C",REPO,"status","--porcelain","--untracked-files=normal","--","scripts","tools"),
                "Usare il codice della revisione approvata senza modifiche locali")
        require(m.matches(r"[a-zA-Z0-9_-]{1,63}",self.cfg["semanticService"]),
                "Indicare il nome del servizio libpq di sola lettura")

    def check_iam(self):
        opt = self.cfg["iam"]
        if self.c["iamKind"] == "existing-iam":
            from tools.iam_profile.plan import gate
            iam, snapshot, receipt = (private(opt[k]) for k in ("profile","snapshot","receipt"))
            require(not self.cfg["addresses"]["iam"] and not self.cfg["images"]["keycloak"]
                    and self.site["access"]["certificates"]["iam"]["chain"] != str(self.root/"ca.pem")
                    and gate(iam, snapshot, receipt)["status"] == "VERIFIED"
                    and iam["installationId"] == self.site["access"]["installationId"]
                    and receipt["kind"] == "existing-iam" and receipt["issuer"] == access.origins(self.site)["issuer"],
                    "Servono profilo, osservazione e ricevuta IAM coerenti")
        else:
            require(self.cfg["addresses"]["iam"] and self.cfg["images"]["keycloak"]
                    and m.matches(r"https://[A-Za-z0-9./:_-]+", opt["callback"])
                    and m.matches(contract.NAME,opt["admin"]), "Indicare callback HTTPS e amministratore Keycloak")

    def preflight(self):
        c, s = self.c, self.site
        self.check("sito e A2", "Riconciliare sito, A2 e macchina", self.bindings)
        self.check("motore A5", "Verificare motore e binari A5", self.engine)
        self.check("certificati e porte", "Verificare certificati e porte", self.listeners)
        self.check("deposito", "Verificare il profilo del deposito", self.storage)
        self.check("proxy", "Verificare i permessi del proxy di sistema",
                   lambda: trusted("/usr/lib/systemd/systemd-socket-proxyd"))
        self.check("reti", "Verificare reti A5 e indirizzi", self.networks)
        self.check("utenti", "Verificare le identità locali", lambda: require(
            m.accounts(c, True) == self.machine_done["utenti"], "Ripristinare UID e GID"))
        self.check("CA", "Verificare CA e truststore", lambda: require(
            m.verify_authority(c, self.ca) == self.machine_done["autorita"], "Autorità cambiata"))
        self.check("materiali", "Verificare i materiali della generazione", lambda: require(
            m.verify_root(c, self.ca, self.root, self.owner) == self.machine_done["materiali"], "Materiali cambiati"))
        self.check("orologio e DNS", "Verificare sincronizzazione e nome macchina", lambda: require(
            m.clock(c) is None and
            os.uname().nodename == c["dnsName"], "Correggere orologio o DNS"))
        self.check("runner", "Verificare runner e checkout", self.routing)
        self.check("IAM", "Controllare IAM", self.check_iam)
        if c.get("iamKind") == "existing-iam" and not self.errors and (
                not self.state or "moduli" not in self.state["done"]):
            self.check("sessione IAM", "Verificare la sessione di lettura IAM",
                       lambda: bootstrap_state(self, dict(issuer=access.origins(s)["issuer"],
                                                         clients=s["access"]["clients"])))
        self.check("codice", "Correggere access.codeRoot", lambda: self.code_root())
        if not self.local:
            self.check("archivio runner", "Installare l'archivio runner fissato", self.archive)
            if os.path.lexists(self.r["tokenFile"]):
                self.check("token runner", "Preparare il file privato del token runner", self.token)
        for k, v in self.cfg["sources"].items():
            self.check("sorgenti "+k, "Verificare il percorso sorgente "+k, lambda: trusted(v))
        self.check("OntoPiA", "Correggere l'inventario locale OntoPiA", self.snapshot)
        self.check("D-213", "Completare i materiali D-213", lambda: self.artifacts())
        images = dict(self.cfg["images"])
        if c.get("iamKind") == "existing-iam":
            images.pop("keycloak")
        self.check("PostgreSQL", "Indicare l'immagine PostgreSQL", lambda: images.update(postgres=s["origin"]["image"]))
        self.check("SeaweedFS", "Indicare l'immagine SeaweedFS", lambda: images.update(
            storage=s["access"]["storage"]["renewal"]["server"]["image"]))
        for role, image in images.items():
            self.check("immagine "+role, "Caricare e verificare l'immagine locale "+role, lambda: require(
                m.matches(contract.IMAGE, image) and self.docker("image","inspect","-f","{{.Id}} {{.Architecture}}",image) == image+" amd64",
                "ID immagine diverso o contenuto incompleto"))
        if self.state is None:
            self.check("generazione", "Controllare l'assenza di generazioni precedenti", self.empty)
        if self.state is not None:
            self.check("directory servizi", "Controllare la directory dei servizi", lambda: m.private_directory(self.work))
        modules = s.get("modules")
        for name, row in (modules.items() if isinstance(modules,dict) else ()):
            if name in d213.MODULES:
                self.check("archivio "+name, "Verificare archivio CI e SHA-256 di "+name,
                           lambda: self.archive_pin(row["ci"]["zipSha256"]))
        self.check("archivio Gateway", "Verificare archivio CI e SHA-256 del Gateway",
                   lambda: self.archive_pin(s["access"]["gateway"]["ci"]["zipSha256"]))
        self.check("SQL MCP", "Verificare archivio SQL di MCP",
                   lambda: self.archive_pin(s["modules"]["mcp"]["evidenceSha256"]))
        if self.waits and not self.errors:
            raise diagnostics.ServiceWait(self.waits)
        return self.errors + self.waits

    def engine(self):
        for unit in ("containerd.service", "docker.service"):
            run("systemctl","is-active",unit,wait=True)
            require(run("systemctl","is-enabled",unit) == "enabled", "Abilitare "+unit)
        current = {p:m.checked_file(Path(p)) for p in m.BINARIES}
        require(seed.digest(seed.canonical(current)) == self.machine_done["docker"],
                "Ripristinare i binari e le unità della preparazione")

    def storage(self):
        from tools.storage import generation
        generation.validate(self.site["access"]["storage"], m.frame_spec.path)
        for binary in (generation.BUSYBOX, generation.PROXY):
            trusted(binary)

    def listeners(self):
        a = self.site["access"]
        local = self.c["iamKind"] == "keycloak-ouf"
        require(self.site["recovery"].keys() == recovery.a5_keys(self.cfg), "Verificare il profilo TLS e il guardiano")
        if "tls" in self.cfg:
            from scripts.a5 import tls_pubblico
            t = self.cfg["tls"]
            require(self.site["iamPort"] == self.site["gatewayPort"] == 443
                    and (t["api"], t["iam"]) == (self.site["domain"], self.site["iamHost"])
                    and self.site["recovery"]["caddy"] == tls_pubblico.recovery(self.c["generation"], self.c["network"]),
                    "Controllare i due nomi, la porta e l'inventario Caddy")
        else:
            require(not local or self.site["iamPort"] != self.site["gatewayPort"],
                    "Separare le porte HTTPS pubbliche sulla stessa macchina")
        for role in ("public", "gateway", "control", *(["iam"] if local else [])):
            spec = a["certificates"][role]
            require(spec["certificate"] == str(self.root/role/(role+".pem"))
                    and spec["chain"] == str(self.root/"ca.pem") and type(spec["uid"]) is int and spec["uid"] > 0,
                    "Controllare proprietario e percorso TLS di "+role)
        require(a["certificates"]["control"]["uid"] == a["control"]["uid"],
                "Allineare l'identità TLS del controllo Gateway")
        require(a["certificates"]["public"]["uid"] == a["certificates"]["gateway"]["uid"],
                "Verificare la lettura del certificato a monte da APISIX")

    def archive_pin(self, pin):
        require(m.matches(contract.SHA,pin), "Indicare lo SHA-256 del pacchetto")
        path = self.root/"inbox"/(pin+".zip")
        require(m.checked_file(path) == pin, "Archivio cambiato")

    def archive(self):
        archive = trusted(self.r["archive"])
        pin = m.checked_file(archive)
        require(pin+"  $archive" in (HERE.parent/"bootstrap-runner.sh").read_text(), "SHA-256 runner diverso")

    def token(self):
        path = trusted(self.r["tokenFile"])
        m.checked_file(path, mode=0o600)
        require(path.stat().st_size <= 1024 and re.fullmatch(rb"[A-Za-z0-9_.-]{1,1023}\n?",path.read_bytes()),
                "Sostituire il file del token")

    def snapshot(self):
        policy = self.inputs["policy"]
        ontopia.weekly(policy["weekly"])
        actual = ontopia.inventory(trusted(self.cfg["snapshot"]))
        require(all(policy[k] == v for k,v in actual.items()), "Verificare le impronte del mirror")

    def realign_checkout(self, commit):
        from scripts.a5.destinazione import normalize_checkout
        require(trusted(self.site["access"]["codeRoot"]) == REPO and m.matches("[a-f0-9]{40}", commit)
                and run("git","-C",REPO,"rev-parse","HEAD") == commit
                and not run("git","-C",REPO,"status","--porcelain"),
                "Verificare revisione e pulizia del clone installato")
        tracked = run("git","-C",REPO,"ls-files","-z").rstrip("\0").split("\0")
        normalize_checkout(REPO, tracked)
        self.code_root()

    def code_root(self):
        from tools.site_profile.operations import check_code_root
        code = self.site["access"]["codeRoot"]
        require(trusted(code) == REPO, "Usare il checkout locale verificato")
        for package in ("cert_autorenew","site_profile","storage","site_health","capture"):
            check_code_root(str(REPO/"tools"/package))

    def artifacts(self):
        s = self.site
        pins = base.certificate_pins(self.c["generation"])
        require(s["access"].get("pins", pins) == pins, "Correggere i pin SPIFFE della generazione")
        try:
            d213.inputs(ontopia.initial(s, self.inputs["policy"]), self.root/"inbox")
        except ValueError as exc:
            if str(exc).startswith("Manca "):
                raise Stop(str(exc)) from None
            raise

    def empty(self):
        from tools.storage.generation import verify_empty
        verify_empty(Path(self.site["access"]["storage"]["root"]))
        for p in (A2, CERT, UNITS/"ouf-certificati.timer", UNITS/"ouf-accendi.service",
                  UNITS/"ouf-guardian.timer", UNITS/"ouf-mcp-maintenance.timer", UNITS/"ouf-mcp-maintenance.service",
                  UNITS/ontopia_refresh.TIMER, UNITS/"ouf-ontopia.service", recovery.DEST, recovery.STATE):
            require(not os.path.lexists(p), "Risorsa già presente "+str(p))
        require(not self.work.exists() or not any(self.work.iterdir()), "Directory servizi occupata")

    def docker(self, *args):
        return run("docker","--host","unix://"+self.site["dockerSocket"], *args, wait=True)

    def save(self, data):
        self.work.mkdir(mode=0o700, exist_ok=True)
        m.private_directory(self.work)
        if data["pending"] is None:
            os.sync()  # A completed phase is on disk with everything its services wrote.
        profile.sync_dir(self.root)
        profile.save(self.journal, data)

    def compile(self, folder, *, bench=False):
        cfg = self.cfg
        # A vote or a temporary outage must not rerun five archive extractions
        # and a JVM for each already completed stage. Bind the entire output.
        seal = self.work/(folder.name+".files")
        def fingerprint():
            from scripts.a5.consegna import hashes
            return contract.digest([self.plan, hashes(folder)])
        if seal.exists():
            m.checked_file(seal, mode=0o600)
            require(seal.read_text() == fingerprint(), "Uscita D-213 cambiata "+folder.name)
            batch = load(folder/"d213.json")
            if folder in (self.created, self.live):
                records = d213.database_result(A2/"state", load(self.draft/"d213.json"))
                require(records["instanceReceipt"] == batch["instanceReceipt"] and
                        records["bootstrapReceipts"] == batch["receipts"], "Ricevute cambiate")
            if folder == self.live:
                from tools.site_profile import ontopia_check
                seen = ontopia_check.publication(dict(self.site, bootstrapReceipts=batch["receipts"]),
                                                  cfg["semanticService"], batch["ontopia"])
                opening = self.state["done"].get("apertura")
                if not opening and self.state["pending"] == "apertura":
                    if window.window(batch, A2/"state")["steps"][-2]["done"]:
                        opening = contract.digest(batch)
                if opening:
                    require(contract.digest(batch) == opening, "Distinta di apertura cambiata")
                    ontopia_check.continuity(batch["ontopia"], seen)
                else:
                    require(all(batch["ontopia"][k] == v for k,v in seen.items()), "Catalogo cambiato")
            recovery.check_memory(recovery.limits(batch["recovery"]))
            return batch
        require(folder != self.live or "catalogo" not in self.state["done"], "Manca il sigillo di apertura")
        args = ["--require-access","--ontopia",cfg["policy"],"--authorization-sources",
                *(cfg["sources"][k] for k in ("onboarding","mcp","gateway")),
                "--a2-base", self.created/"a2.json" if folder == self.live else cfg["a2Base"]]
        if folder != self.draft:
            args.extend(["--database-state",A2/"state"])
        if folder == self.live:
            args.extend(["--semantic-service",cfg["semanticService"]])
        # Reuse D-144 only with its original, journal-bound inputs. prepare()
        # compares the JAR, properties, policy and actual staged snapshot.
        baseline = None
        if "distinta" in self.state["done"]:
            draft = load(self.draft/"d213.json")
            require(contract.digest(draft) == self.state["done"]["distinta"], "Distinta cambiata")
            baseline = draft["ontopia"]
        with contextlib.redirect_stderr(io.StringIO()):
            result = d213.main(list(map(str, [*args, cfg["site"], folder])), baseline_frame=baseline, propagate=True, bench=bench)
        if result == 75:
            raise TimeoutError
        require(result == 0, "Verificare distinta, sorgenti e ricevute con tools.site_profile.d213")
        batch = load(folder/"d213.json")
        recovery.check_memory(recovery.limits(batch["recovery"]))
        for name, pin in batch["access"]["files"].items():
            require(ontopia.file_hash(folder/name) == pin, "File pubblicato diverso dalla distinta")
        base.put(seal, fingerprint().encode())
        return batch

    def distinta(self):
        ontopia_refresh.prepare_directory(self.root)
        mirror = ontopia.stage(Path(self.cfg["snapshot"]), self.root, self.inputs["policy"])
        for path in [mirror, *mirror.rglob("*")]:
            os.chown(path, 0, d213.MODULES["semantic"][0])
            path.chmod(0o550 if path.is_dir() else 0o440)
        batch = self.compile(self.draft)
        require(batch["status"] == "DRAFT", "Usare una distinta iniziale")
        from tools.privileged_executor.gateway_policy import valid_profile
        require(valid_profile(load(self.draft/"a2.json")["gateway"]), "Verificare il profilo Gateway di A2")
        if self.c["iamKind"] == "existing-iam":
            for delta in self.iam_changes():
                require(not delta["additions"], "Qualificare anche le aggiunte CSV sul gestore IAM esterno")
        return contract.digest(batch)

    def iam_changes(self):
        return [load(self.draft/"iam-additions.json"), load(self.draft/"authorization.json")["iamAfterAccess"]]

    def approve_iam(self):
        changes = [d["approvalSha256"] for d in self.iam_changes() if d["additions"]]
        if not changes:
            return
        pin = contract.digest(dict(plan=self.plan, changes=changes))
        path = self.work/"iam.sha256"
        if not path.exists():
            print("Esaminare le aggiunte IAM in", self.draft, "e depositare", pin, "in", path)
            raise TimeoutError
        m.checked_file(path,mode=0o600)
        require(path.read_text().strip() == pin, "Verificare l'approvazione delle aggiunte IAM")

    def issue(self, directory, gid, *roles):
        if roles != ("postgres",):
            base.put(directory/"ca.pem", (self.root/"ca.pem").read_bytes(), gid)
        journal = Path("/var/lib")/("ouf-"+self.c["generation"]+"-tls")/"giornale.json"
        for role in roles:
            def observe():
                return clocked(journal)["items"].get(role,{}) if journal.exists() else {}
            def first():
                p = subprocess.run([CERT,"rinnova","--riga",role,"--iniziale"], timeout=600,
                                   capture_output=True, env=seed.ENV, stdin=subprocess.DEVNULL)
                diagnostics.check_child(p, pending=True)
                return observe()
            base.initial(self.root, role, directory, observe, first)

    def certificates(self):
        draft = self.draft
        files = load(draft/"d213.json")["access"]["files"]
        rows = load(draft/"tls.json")["rows"]
        units = set(base.tls_units(files, rows)) | base.token_units(files)
        lib = Path("/usr/libexec/ouf")
        lib.mkdir(mode=0o755, exist_ok=True)
        targets = {UNITS/name:(draft/name).read_bytes() for name in units}
        targets[CERT] = (draft/"ouf-certificati").read_bytes()
        for name in files:
            if re.fullmatch("prova-tls-[a-z0-9-]+",name):
                targets[lib/name] = (draft/name).read_bytes()
            if re.fullmatch(r"tokens-[a-z0-9-]+\.json",name) or name == "tls.json":
                base.put(self.root/name,(draft/name).read_bytes())
        install_units(targets)
        for role in ("postgres","gateway","public","iam"):
            row = rows[role]
            if role == "iam" and self.c["iamKind"] == "existing-iam":
                require(row["adapter"] == "watch", "IAM esterno richiede sorveglianza TLS")
                continue
            spec = row["files"][0]
            dest = Path(spec["path"]).parent
            require(dest == self.root/("postgres-tls" if role == "postgres" else role),
                    "Percorso TLS diverso dal servizio "+role)
            dest.mkdir(exist_ok=True)
            seed.trusted(dest)
            os.chown(dest, 0, spec["uid"])
            dest.chmod(0o750)
            self.issue(dest, spec["uid"], role)
        # Do not let a calendar tick renew absent pairs before their clients exist.
        return files["tls.json"]

    def register(self, registration=None):
        unit = self.r["unit"]
        def prop(key):
            return run("systemctl","show",unit,"-p",key,"--value")
        state = prop("ActiveState")
        if state in ("activating", "deactivating", "reloading"):
            raise TimeoutError
        uid = self.machine_done["utenti"]["runner"][0]
        record = self.work/"registrazione.json"
        token = Path(self.r["tokenFile"])
        retire(token, record)
        if state != "active":
            require(state in ("inactive", "failed"), "Stato runner sconosciuto")
            if registration is not None:
                from scripts.a5.github import deposit
                deposit(token,record,registration)
            if not token.exists():
                print("Depositare un nuovo token privato per il runner effimero")
                raise TimeoutError
            self.token()
            require(not prop("FragmentPath") and not prop("DropInPaths"), "Unità runner occupata")
            body = (HERE.parent/"bootstrap-runner.sh").read_text()
            with consumption(token, record):
                run(*runner_command(self.c,self.a2,self.r,uid,body), timeout=330, wait=True)
        if prop("ActiveState") != "active":
            raise TimeoutError
        require(record.exists() and prop("User") == self.c["runnerAccount"] and prop("Type") == "notify"
                and prop("Transient") == "yes",
                "Verificare identità e registrazione del runner")
        return self.r["label"]

    def next_job(self, batch, *, flow=None):
        if flow is None:
            flow = window.window(batch, A2/"state", routes=self.inputs["routes"])
        upcoming = flow["next"]
        print("Prossimo passo", upcoming["step"], upcoming.get("workflow") or "")
        if self.local:
            from scripts.a5.local_a2 import advance
            advance(self, batch, flow)
            return
        if upcoming.get("run"):
            print("Riprendere il run", upcoming["run"], "senza nuovo invio")
        if (upcoming.get("workflow") or "").endswith(".yml"):
            if upcoming.get("inputs") and not upcoming.get("run"):
                from tools.site_profile.operations import dispatch
                print("Comando per il responsabile autorizzato", dispatch(upcoming, self.a2))
            self.register()
        raise TimeoutError

    def authorization(self, final):
        # The operator attests the actual publication, not just receipt of a job.
        if final and not (self.work/"bootstrap-session.verified").exists():
            self.authorization(False)
        name = "active" if final else "bootstrap"
        path = self.created/"authorization.json"
        plan = load(path)
        pin = contract.digest(dict(stage=name, installation=self.plan, authorization=plan))
        approval = self.work/("human-"+name+".sha256")
        if not approval.exists():
            from scripts.a5 import ingresso
            ingresso.prepare(self)
            print("Ingresso amministrativo verificato. Usare ingresso.py nella fase",
                  "attiva" if final else "persona e bootstrap")
            raise TimeoutError
        m.checked_file(approval, mode=0o600)
        require(approval.read_text().strip() == pin, "Riesaminare autorizzazione HUMAN "+name)
        require(not (self.work/"ritorno-ths.json").exists(), "Riprendere ingresso.py per ritirare il callback THS")
        decision = private(str(self.work/"pubblica.decision.json"))
        view = decision["view"]
        require(view["installation"] == self.plan and view["action"] == "pubblica"
                and view["request"]["bundle"] == plan["bundle"] and decision["sha256"] == contract.digest(view),
                "Riconciliare la decisione iniziale con la politica")
        if final:
            outcome = private(str(self.work/"attiva.json"))
            require(outcome["installation"] == self.plan and outcome["result"]["action"] == "ALIGNED"
                    and outcome["proposal"]["state"] == "PUBLISHED", "Verificare la pubblicazione THS")
        temporary, closed = bootstrap_state(self, plan)
        if temporary:
            print("Rimuovere lo scope di bootstrap dal client THS")
            raise TimeoutError
        stamp = contract.digest([self.plan, plan]).encode()
        base.put(self.work/"bootstrap-scope.verified", stamp)
        # Later THS approvals open new sessions. Require one verified closure
        # after scope removal, before allowing those approvals.
        receipt = self.work/"bootstrap-session.verified"
        if not receipt.exists() and not closed:
            print("Chiudere la sessione THS del bootstrap e riprendere")
            raise TimeoutError
        base.put(receipt, stamp)
        if final:
            base.put(self.work/"ingresso.ristretto", stamp)

    def local_steps(self, batch, *, opening):
        for _ in range(len(d213.MODULES)+3):
            steps = window.window(batch, A2/"state", routes=self.inputs["routes"])["steps"]
            if opening:
                ready = steps[-2]["done"]
            else:
                ready = steps[4]["done"] and all(item["done"] for item in steps
                    if item["workflow"] == "module-install.yml" and item["step"] != "mcp")
            if not opening and steps[4]["done"]:
                self.authorization(ready)
            if ready:
                return
            self.next_job(batch)  # Hosted jobs always wait for the operator.
            current = window.window(batch, A2/"state", routes=self.inputs["routes"])["steps"]
            require(sum(r["done"] for r in current) > sum(r["done"] for r in steps),
                    "Riconciliare la ricevuta A2 prima di continuare")
        raise Stop("Sequenza A2 oltre la finestra prevista")

    def activate_tokens(self, timers):
        state = self.root/"renewals"
        state.mkdir(mode=0o700, exist_ok=True)
        profile.private_dir(state)
        try:
            base.refresh(self.draft, installed=self.root)
        finally:
            # Even a failed first grant must leave every retry timer armed.
            for name in timers:
                enabled(name)

    def reconcile(self, step, expected):
        from tools.storage import generation as storage
        from scripts.a5 import endpoints
        done, pending = self.state["done"], self.state["pending"]
        if step == "salute":
            from scripts.a5 import salute
            return salute.install(self)
        service = endpoints.Services(self)
        resume_modules = recovery.resume_modules
        if pending == "apertura" and step in ("proxy", "moduli", "apertura") and self.local:
            from functools import partial
            from scripts.a5 import local_a2
            opening = partial(local_a2.private_opening, self)
            if step == "proxy":
                # The final selectors may be on disk before APPLIED.
                from tools.platform_restart import identity
                with identity.release_locks([dict(executorRoot=A2)], exclusive=True):
                    opening(A2/"state")
            else:
                resume_modules = partial(resume_modules, opening=opening)
        if "avvio" in done:
            if step == "avvio":
                return self.boot()
            return expected
        if step == "distinta":
            return self.distinta()
        if step == "deposito":
            return base.expect(storage.run(load(self.draft/"storage.json")), "READY")["cid"]
        if step == "certificati":
            return self.certificates()
        if step == "iam":
            if self.c["iamKind"] == "keycloak-ouf" and not expected:
                self.approve_iam()
            proof = service.iam(expected)
            if self.c["iamKind"] == "keycloak-ouf":
                self.activate_tokens(done["materiali"])
            return proof
        if step == "materiali":
            external = self.c["iamKind"] == "existing-iam"
            timers = materials(self)
            if external:
                self.activate_tokens(timers)
            return timers
        if step == "etcd":
            return service.etcd(expected)
        if step in ("gateway","proxy"):
            return service.apisix(step == "gateway", expected)
        if step == "control":
            return service.control(expected)
        if step == "a2":
            if "banche" in done or pending == "banche" and (self.created/"a2.json").exists():
                return expected
            return install_executor(self.draft, self.work)
        if step == "runner":
            return "locale" if self.local else expected or self.register()
        if step == "banche":
            draft = load(self.draft/"d213.json")
            # After apply.result A2 reuses its receipt, even across a power loss.
            # Restore liveness before asking for bootstrap, without replaying CREATE.
            try:
                d213.database_result(A2/"state", draft)
            except TimeoutError:
                from tools.module_release import instance
                db = draft["databases"]["mcp"]
                if (Path(db["journal"])/("instance-"+db["instanceSha256"])/"receipt.json").exists():
                    peer = instance.approved(db)
                    service.postgres(peer["postgresCid"])
                self.next_job(draft)
            batch = self.compile(self.created)
            require(batch["status"] == "CREATED" and all(r["status"] == "CREATED" for r in batch["receipts"].values()),
                    "Verificare le cinque ricevute di bootstrap")
            base.database_files(batch)
            service.postgres(batch["instanceReceipt"]["postgresCid"])
            if pending == "catalogo" or pending == "moduli":
                # Power may have failed before the reader's finally block.
                # Close it as soon as PostgreSQL is back, even if IAM must wait.
                from scripts.a5 import lettura
                lettura.revoke(batch, "onboarding" if pending == "moduli" else "semantic")
            if "catalogo" not in done and not (pending == "catalogo" and (self.live/"a2.json").exists()):
                install_executor(self.created, self.work)
            return contract.digest(batch)
        if step == "moduli":
            roles = set(profile.GATED)-{"mcp"}
            installed = window.resume_roles(self.created, A2/"state", roles)
            if expected or installed:
                batch = self.compile(self.created)
                require(contract.digest(batch) == done["banche"], "Distinta delle banche cambiata")
                try:
                    resume_modules(batch, A2/"state", roles=roles if expected else installed)
                except recovery.GatewayWait:
                    # AVVIO belongs to the same phase. Let its owner resume the
                    # existing run or report its recorded refusal, then replan.
                    if not expected and installed == {"onboarding"}:
                        flow = window.window(batch, A2/"state", routes=self.inputs["routes"])
                        job = flow["next"]
                        if (not flow["steps"][4]["done"] and job["workflow"] == "gateway-release.yml"
                                and job.get("phase", "apply") == "apply"):
                            self.next_job(batch, flow=flow)
                    raise
                if expected:
                    return service.m8(expected)
            batch = load(self.created/"d213.json")
            self.local_steps(batch, opening=False)
            return service.m8(expected)
        if step == "lettori":
            from scripts.a5 import evidence
            return evidence.start(service, load(self.created/"d213.json"), expected)
        if step == "catalogo":
            from scripts.a5 import lettura
            created = load(self.created/"d213.json")
            with lettura.service(self.root, created, "semantic", self.cfg["semanticService"]):
                if not (self.work/"live.files").exists():
                    # The build takes minutes and asks this last. An early answer must not throw it away.
                    from tools.site_profile import ontopia_check
                    ontopia_check.publication(dict(self.site, bootstrapReceipts=created["receipts"]),
                                              self.cfg["semanticService"], created["ontopia"])
                batch = self.compile(self.live)
            if batch["ontopia"]["phase"] != "ACKED":
                raise TimeoutError
            return install_executor(self.live,self.work)
        if step == "apertura":
            m.m8clock.require_ready()
            batch = load(self.live/"d213.json")
            # MCP dipende dai lettori e dal profilo installato nella fase catalogo.
            if expected or window.resume_roles(self.live, A2/"state", {"mcp"}):
                resume_modules(batch, A2/"state", roles={"mcp"})
            self.local_steps(batch, opening=True)
            endpoints.ready(lambda: service.m8(done["moduli"], operational=True))
            return contract.digest(batch)
        if step == "caddy":
            from scripts.a5 import caddy
            return caddy.start(service, expected)
        if step == "avvio":
            if not expected:
                from scripts.a5 import policy
                batch = load(self.live/"d213.json")
                require(contract.digest(batch) == done["apertura"], "Distinta di apertura cambiata")
                reader = "ouf-permessi-csv.service"
                install_units({UNITS/reader:policy.unit(self.root, REPO, batch)})
                run("systemctl", "enable", reader)
                probe = subprocess.run([CERT, "controlla"], timeout=900, capture_output=True, env=seed.ENV)
                diagnostics.check_child(probe, pending=True)
                directory = Path("/var/lib")/("ouf-"+self.c["generation"]+"-tls")
                items = clocked(directory/"giornale.json")["items"]
                from tools.cert_autorenew import manager
                if any(items.get(k, {}).get("phase") != manager.DONE
                       for k, row in load(self.root/"tls.json")["rows"].items() if row["adapter"] == "internal"):
                    raise TimeoutError
                enabled("ouf-certificati.timer")
                run(sys.executable,"-I","-B",INSTALL,"finish",self.live/"a2.json",timeout=3600)
            self.weekly()
            return self.boot()
        raise Stop("Fase sconosciuta")

    def weekly(self):
        batch = load(self.live/"d213.json")
        pin = self.state["done"]["apertura"]
        require(contract.digest(batch) == pin, "Distinta di apertura cambiata")
        service = self.cfg["semanticService"]
        ontopia_refresh.Update(self.root, batch, service, self.local).initialize()
        files = ontopia_refresh.units(self.root, REPO, pin, service, self.local)
        install_units({UNITS/name: data for name, data in files.items()})
        enabled(ontopia_refresh.TIMER)

    def boot(self):
        original = UNITS/recovery.install.UNIT
        alias = UNITS/"ouf-accendi.service"
        if not os.path.lexists(alias):
            alias.symlink_to(original.name)
            profile.sync_dir(UNITS)
        require(alias.is_symlink() and alias.resolve(strict=True) == original, "Verificare l'alias di avvio")
        run("systemctl","daemon-reload")
        meta = load(recovery.DEST/"installation.json")
        require(ontopia.file_hash(recovery.DEST/"profile.json") == meta["profileSha256"]
                and ontopia.file_hash(original) == meta["unitSha256"]
                and run("systemctl","show",alias.name,"-p","FragmentPath","--value") == str(original),
                "Controllare profilo e unità di avvio installati")
        for unit in (original.name,ontopia_refresh.TIMER,"ouf-guardian.timer","ouf-mcp-maintenance.timer","ouf-certificati.timer","ouf-permessi-csv.service"):
            require(run("systemctl","is-enabled",unit) == "enabled", "Abilitare "+unit)
        for timer in (ontopia_refresh.TIMER,"ouf-guardian.timer","ouf-mcp-maintenance.timer","ouf-certificati.timer"):
            run("systemctl","is-active",timer,wait=True)
        from tools.site_profile import control
        import time
        receipt = self.state["done"]["control"]
        require(self.docker("inspect", "-f", "{{.Id}}", self.site["access"]["control"]["container"]) == receipt["cid"],
                "Identità controllo Gateway cambiata")
        from scripts.a5 import evidence
        from tools.site_profile import minima
        batch = load(self.live/"d213.json")
        evidence.verify(self, batch, self.state["done"]["lettori"])
        spec = batch["recovery"]
        minima.inventory(spec, site=self.site)
        for role, row in spec["services"].items():
            host = base.protections.inspect(self.docker, role, row["memoryBytes"], row["name"])
            minima.compare(role, host)
        for unit in receipt["collectors"]:
            run("systemctl", "is-active", unit, wait=True)
        control.observed(self.root, time.time())
        for name in self.state["done"]["materiali"]:
            run("systemctl","is-active",name,wait=True)
        if "tls" in self.cfg:
            require(self.docker("inspect","-f","{{.Id}}",self.c["generation"]+"-caddy")
                    == self.state["done"]["caddy"], "Identità Caddy cambiata")
            require(run("systemctl", "is-enabled", "ouf-tls-pubblico.timer") == "enabled",
                    "Abilitare il controllo TLS pubblico")
            run("systemctl", "is-active", "ouf-tls-pubblico.timer", wait=True)
        if "liveCatalog" in self.site and "avvio" not in self.state["done"]:
            catalog_timer(self)
        return meta["profileSha256"]


def main(argv):
    if argv in (["--help"], ["-h"]):
        print("""Servizi A5 dopo machine.py. Debian 13, root, checkout fidato.
python3 -I -B scripts/a5/services.py checkout /percorso/servizi.json COMMIT
python3 -I -B scripts/a5/services.py modello
python3 -I -B scripts/a5/services.py controlla /percorso/servizi.json
python3 -I -B scripts/a5/services.py prepara /percorso/servizi.json
python3 -I -B scripts/a5/services.py runner /percorso/servizi.json
Usare file privati root 0600. runner.tokenFile indica solo il percorso.
Il controllo non installa nulla. prepara riprende lo stesso piano, compresi
i passaggi D-213. 75 indica attesa, 2 richiede correzione, 0 indica successo.
Vedere docs/OUF_A5_SERVIZI.md per materiali, approvazioni e collaudo.""")
        return 0
    if argv == ["modello"]:
        print(json.dumps(model(), indent=2))
        return 0
    try:
        assisted = len(argv)==3 and argv[0]=="runner"
        checkout = len(argv)==3 and argv[0]=="checkout"
        require(checkout or assisted or len(argv) == 2 and argv[0] in ("controlla","prepara","runner"), "Consultare --help")
        require(sys.platform == "linux" and sys.flags.isolated and os.geteuid() == 0,
                "Usare root e Python isolato (-I) su Debian 13")
        import fcntl
        os.umask(0o077)
        cfg = private(argv[1])
        errors = parameters(cfg)
        if errors:
            for error in errors:
                print("A5_PARAMETERS · Fase servizi · componente parametri · azione", error, file=sys.stderr)
            return 2
        with contextlib.ExitStack() as stack:
            fd = os.open(m.STATE.parent, os.O_DIRECTORY|os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX|fcntl.LOCK_NB)
            host = Host(cfg)
            if checkout:
                host.realign_checkout(argv[2])
                print("Permessi del checkout ripristinati e codeRoot verificato. Procedere al piano A2.")
                return 0
            if argv[0] == "runner":
                if host.waits and not host.errors:
                    raise diagnostics.ServiceWait(host.waits)
                if host.errors:
                    raise diagnostics.ServiceChecks(host.errors + host.waits)
                require(not host.local and "a2" in journal_state(host)["done"],
                        "Verificare il piano A2 del runner")
                host.installed_routes()
                host.routing()
                host.archive()
                if assisted:
                    require(not sys.stdin.isatty() and contract.digest(host.a2)==argv[2],
                            "Registrazione — verificare il profilo A2 e il canale privato")
                label = host.register(sys.stdin.buffer if assisted else None)
                state = journal_state(host)
                if assisted and state["pending"] == "runner":
                    # The first queued job can finish before the next automatic resume.
                    state["done"]["runner"] = label
                    state["pending"] = None
                    host.save(state)
                print("Runner attivo", label)
                return 0
            remaining = converge(host, argv[0] == "prepara")
        if remaining:
            print("Da completare", ", ".join(remaining))
        else:
            print("Avvio e guardiano abilitati")
        return 0
    except Exception as exc:
        wait = diagnostics.transient(exc)
        if isinstance(exc, profile.Held) and str(exc) == "RELEASE_JOURNAL_UNVERIFIED":
            from scripts.a5.local_a2 import journal_context
            journal_context(exc)
        print(diagnostics.stop(getattr(exc, "a5_phase", "servizi"), exc, wait=wait), file=sys.stderr)
        return 75 if wait else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
