"""D-213 rehearsal on a dedicated, offline Linux Docker Engine (never Desktop's shared daemon)."""
import argparse
import contextlib
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from tools.module_release import bootstrap, contract, generation, instance, install_operation, supervised_gate
from tools.row_model_profiles import load, require
from tools.site_profile import access, d213, ontopia
from tools.site_profile.recovery import DEFAULTS, check_memory, limits
from tools.site_profile import foundation
from tools.site_profile.foundation import (certificate_inputs, delegates, expect, key, mount,
                                           put, refresh, tls_units)
from scripts.a5 import machine
import seaweed_generation as sea
import site_access
import prova_postgres
from tools.site_profile import first_site
from scripts.a5 import artifacts
from tools.site_profile.first_site import publisher_template, gateway_defaults, sql_directories
from scripts.a5.artifacts import run, docker, weed_image, copy_pin, schema_proof, WEED

SOCKET = "/var/run/docker.sock"
MODULES = d213.MODULES
STEPS = "raccogli prepara distinta accendi permessi rinnova controlla percorso sentinelle spegni".split()


@contextmanager
def phase(number):
    """Tempo trascorso escluso il backoff esplicito, anche sui tentativi interrotti."""
    started = time.monotonic_ns()
    waits = [0]
    try:
        yield waits
    finally:
        elapsed = time.monotonic_ns() - started
        print("Misura", number, (elapsed-waits[0])//1_000_000, waits[0]//1_000_000, flush=True)

def template():
    modules, gateway = publisher_template()
    sources = {k:"/lab/"+v for k,v in dict(onboarding="wt-580b",mcp="wt-675",gateway="wt-629",
                                           ingestion="wt-663",semantic="wt-641",udp="wt-601").items()}
    return dict(modules=modules,gateway=gateway,sources=sources,snapshot="/lab/snapshot",
                postgres=None,apisix=None,control=None,m8=None,keycloak=None,subnet="172.29.232.0/24")


def lab_root(name):
    require(re.fullmatch("[a-z][a-z0-9]{2,10}", name), "Nome laboratorio non valido")
    return Path("/var/lib") / ("ouf-lab-" + name)


def code_root(root):
    return Path("/opt")/(root.name+"-code")


def install_code(target, source=REPO):
    """The issuer runs without privileges: a checkout under a private home is out of its reach."""
    if target.exists():
        return
    work = target.with_name(target.name+".new")
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(source, work, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    for path in (work, *work.rglob("*")):
        if not path.is_symlink():
            path.chmod(0o755 if path.is_dir() or path.stat().st_mode & 0o100 else 0o644)
    os.replace(work, target)


def save(path, value):
    put(path, json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def apply(root, name, runner, profile, status):
    """729: replace local plan/apply dispatch here, preserving the approval on RETRY."""
    path = root / (name + ".approval")
    pin = contract.digest(profile)
    if not path.exists():
        plan = expect(runner.plan(profile), "PLANNED")
        save(path, dict(profile=pin, stamp=plan["planSha256"]))
    saved = load(path)
    require(saved["profile"] == pin, "Profilo cambiato " + name)
    print("Apply", name, saved["stamp"], flush=True)
    return expect(runner.apply(profile, saved["stamp"]), status)


def stop_label(label):
    require(re.fullmatch(r"ouf\.[a-z.]+=[a-z0-9]+", label), "Etichetta")
    for cid in docker("ps", "--no-trunc", "-q", "--filter", "label="+label).splitlines():
        require(contract.matches(contract.SHA, cid), "CID")
        docker("stop", "--time", "40", cid)


def collect(root, source, cfg):
    return artifacts.collect(root, source, cfg, run=run)


def certificates(root, site, pg_uid):
    base = root/"new"
    pki = root/"pki"
    certificate_inputs(site, pg_uid)
    cfg = dict(paths=dict(root=str(base)), generation=root.name)
    if not pki.exists():
        machine.publish_directory(pki, lambda d: machine.build_authority(cfg, d))
    machine.verify_authority(cfg, pki)
    for name in ("ca.pem", "truststore"):
        data = (pki/name).read_bytes()
        put(base/name, data, mode=0o444)
        put(base/"inbox"/name, data)
        site["files"][name] = d213.sha(data)
    (base/"clients").mkdir(exist_ok=True)
    for name, (raw, gid) in machine.materials(site["access"]["iamKind"], existing=base).items():
        put(base/name, raw, gid, 0o440 if gid else 0o400)


def network(name, subnet, label):
    if not docker("network", "ls", "-q", "--filter", "name=^"+name+"$"):
        docker("network", "create", "--internal", "--label", label, "--subnet", subnet, name)
    net, = json.loads(docker("network", "inspect", name))
    require(net["Internal"] and net["Labels"].get("ouf.lab") == label.split("=")[1]
            and net["IPAM"]["Config"][0]["Subnet"] == subnet, "Rete estranea")
    return net["Id"]


def container(role, label, name, args, start=True):
    return foundation.container(docker, label, name, args, start, role=role)


def prepare(root, cfg, label):
    base = root/"new"
    sea.g.verify_empty(base / root.name)
    (base/"journal").mkdir(exist_ok=True)
    prefix = root.name
    subnet = ipaddress.IPv4Network(cfg.get("subnet", "172.29.232.0/24"))
    require(subnet.is_private and subnet.prefixlen == 24, "Rete privata /24")
    ip = lambda i: str(subnet[i])
    pg = cfg["postgres"]
    weed = cfg.get("weed", WEED)
    if "weed" in cfg:
        require(weed == weed_image(), "SeaweedFS")
    for image in (pg, weed, cfg["keycloak"], cfg["apisix"], cfg["m8"], cfg["control"]):
        require(contract.matches(contract.IMAGE, image) and
                docker("image", "inspect", "-f", "{{.Id}}", image) == image, "Immagine locale")
    proof = schema_proof(root, cfg)
    net = network(prefix, str(subnet), label)
    origin = dict(image=pg, networkId=net)
    jdk = {}
    for name in sea.g.ROLES:
        row = cfg["modules"][name]
        p = dict(ci=row["ci"], inbox=str(base/"inbox"), dockerSocket=SOCKET)
        with tempfile.TemporaryFile() as archive:
            facts = contract.package(p, archive)
            archive.seek(0)
            instance.Docker(p).load(archive, facts)
        with tempfile.TemporaryDirectory(dir=root) as work:
            jdk[name] = sea.jdk_profile(row["ci"]["imageId"], "/opt/java/openjdk", Path(work))
    pg_uid = docker("run", "--pull=never", "--rm", "--network=none",
                    "--entrypoint", "id", pg, "-u", "postgres")
    site = first_site.make(base, prefix, prefix, dict(cfg, weed=weed, subnet=str(subnet)), proof, origin, jdk, int(pg_uid),
                           code_root(root).as_posix(), base/"inbox",
                           dict(zone=prefix+".test", tenant="lab", realm="lab", observer="lab_reader",
                                adminRole="admin-lab", reviewOffice="data", owner="office", operatorRole="operator"))
    certificates(root, site, int(pg_uid))
    mirror = ontopia.stage(Path(cfg["snapshot"]).resolve(), base, load(root/"policy.json"))
    for path in [mirror, *mirror.rglob("*")]:
        os.chown(path, 0, MODULES["semantic"][0])
        path.chmod(0o550 if path.is_dir() else 0o440)
    if not (root/"date").exists():
        save(root/"date", datetime.now(timezone.utc).isoformat())
    site = first_site.issue(site, datetime.fromisoformat(load(root/"date")))
    save(base/"inbox/sito.json", site)
    return site


def generate(root, cfg, phase, **extra):
    print("Profili",phase,flush=True)
    inbox = root/"new/inbox"
    path = inbox/"sito.json"
    if extra:
        site = dict(load(path), **extra)
        path = inbox/("sito-"+phase+".json")
        save(path, site)
    out = root/phase
    cmd = ["--require-access", "--ontopia", root/"policy.json",
           "--authorization-sources", *(cfg["sources"][k] for k in ("onboarding", "mcp", "gateway"))]
    if phase == "live":
        cmd.extend(["--semantic-service", "lab_semantic"])
    baseline = None if phase == "draft" else load(root/"draft/d213.json")["ontopia"]
    said = io.StringIO()
    with contextlib.redirect_stderr(said):
        result = d213.main(list(map(str, [*cmd, path, out])), baseline_frame=baseline)
    for line in said.getvalue().splitlines()[-3:]:
        reason(line)
    if result == 75:
        raise TimeoutError
    require(result == 0, "Generazione "+phase)
    memory = limits(load(out/"d213.json")["recovery"])
    print("Limiti contenitori MiB", sum(memory["memoryBytes"].values()) >> 20)
    check_memory(memory)
    return out


def install_tls(root, draft):
    """Only for the disposable runner. Leave any unrelated installation untouched."""
    files = load(draft/"d213.json")["access"]["files"]
    def approved(name):
        data = (draft/name).read_bytes()
        require(d213.sha(data) == files[name], "File TLS diverso dalla distinta")
        return data

    tls = approved("tls.json")
    units = tls_units(files, json.loads(tls)["rows"])
    put(root/"new/tls.json", tls)
    put(root/"clock.py", b"""import runpy, sys
from pathlib import Path
lab = Path(__file__).parent
sys.argv.pop(0)
program = Path(sys.argv[0])
if (lab/"overlap-observed.json").exists():
    if program.name == "manager.py":
        sys.path.insert(0, str(program.parents[2]))
        from tools.cert_autorenew import common
    else:
        sys.path.insert(0, str(program.parent if program.name == "r3.py" else program.parent.parent/"cert_autorenew"))
        import common
    common.overlap_time = lambda now: now + 92*86400
runpy.run_path(str(program), run_name="__main__")
""")
    put(root/"ouf-certificati", approved("ouf-certificati"), mode=0o700)
    lib = Path("/usr/libexec/ouf")
    lib.mkdir(exist_ok=True)
    require(lib.resolve() == lib and not lib.stat().st_uid and not lib.stat().st_mode & 0o022, "Directory sonde")
    for name in files:
        if re.fullmatch("prova-tls-[a-z0-9-]+", name):
            put(lib/name, approved(name), mode=0o700)
    for name in units:
        require(not any((Path(p)/name).exists() for p in ("/etc/systemd/system", "/usr/lib/systemd/system")),
                "Unità già installata")
        data = approved(name).replace(f"/etc/ouf/{root.name}/issuer.key".encode(), os.fsencode(root/"pki/issuer.key"))
        data = data.replace(f"ReadWritePaths=/etc/ouf/{root.name} ".encode(),
                            b"ReadWritePaths="+os.fsencode(root/"pki")+b" ")
        data = data.replace(f"-/etc/ouf/{root.name} ".encode(), b"-"+os.fsencode(root/"pki")+b" ")
        if name == "ouf-certificati.timer":
            data = data.replace(b"OnBootSec=1min", b"OnActiveSec=1s\nOnUnitInactiveSec=15s")
        elif name in ("ouf-certificati.service", "ouf-certificati-storage.service", "ouf-r3-cert-renewal.service"):
            # Only the disposable lab substitutes a clock. Keep the generated entry points.
            prefix = b"ExecStart=/usr/bin/python3 -I -B "
            require(data.count(prefix) == 1, "Comando timer")
            data = data.replace(prefix, prefix+os.fsencode(root/"clock.py")+b" ")
        put(Path("/run/systemd/system")/name, data, mode=0o644)
    run("systemctl", "daemon-reload")


def transaction(root, role):
    path = Path("/var/lib")/("ouf-"+root.name+"-tls")/"giornale.json"
    return json.loads(path.read_bytes())["items"].get(role, {}) if path.exists() else {}


def tls_reason(tx):
    from tools.cert_autorenew import flow
    roles = {*MODULES, "control", "gateway", "m8", "postgres", "authorization", "public", "iam", "ca", "root"}
    for detail in [*tx.get("waiting", {}).values(), tx]:
        parts = str(detail.get("reason", "")).split(".")
        if (len(parts) == 3 and set(parts[:2]) <= roles
                and parts[2] in flow.TRANSIENT | flow.PERMANENT):
            reason("TLS " + ("bloccato " if detail.get("blocked") else "riprovo ") + ".".join(parts))
    if tx.get("blocked"):
        raise ValueError("TLS_BLOCKED")


def certificate_command(root, role, *options, returning=False):
    action = "ritorna" if returning else "rinnova"
    result = subprocess.run([root/"ouf-certificati", action, "--riga", role, *options],
                            timeout=3600 if role == "ca" else 600, capture_output=True)
    # Policy observations are absent from this lab.
    # Only the named transaction and its freshly verified DER can attest success.
    tx = transaction(root, role)
    if result.returncode:
        tls_reason(tx)
    require(result.returncode in (0, 75), "Comando certificati")
    return tx


def initial(root, role, directory):
    foundation.initial(root/"new", role, directory, lambda: transaction(root, role),
                       lambda: certificate_command(root, role, "--iniziale"))


def rotate(root):
    from tools.cert_autorenew import adapters, identity, manager, runtime
    table = load(root/"new/tls.json")
    rows = {k:v for k,v in table["rows"].items() if v["adapter"] == "internal"}
    progress = root/"rinnova.json"
    log = json.loads(progress.read_bytes()) if progress.exists() else {}
    for role, row in rows.items():
        tx = transaction(root, role)
        if tx.get("initial") and tx["phase"] != manager.DONE:
            tx = certificate_command(root, role)
        if tx.get("phase") != manager.DONE and role not in log:
            if tx.get("initial") and tx.get("reason") == "MissingAck":
                raise TimeoutError("TLS_INITIAL_PENDING")
            raise TimeoutError
        if role not in log:
            require(tx["initial"] and tx["result"] == "RINNOVATO", "Verifica iniziale")
    print("TLS iniziali verificati", flush=True)

    def change(role, rollback=False):
        name = "ritorno" if rollback else role
        row = rows[role]
        leaf = Path(row["certificate"])
        if name not in log:
            before = identity.fingerprint(leaf)
            if rollback:
                original = transaction(root, role)
                require(original["new"] == before and original["old"] == log[role]["before"],
                        "Predecessore PostgreSQL cambiato")
            log[name] = dict(before=before, done=False, seconds=0)
            adapters.save(progress, log)
        entry = log[name]
        if entry["done"]:
            return
        tx = transaction(root, role)
        def completed():
            return (tx.get("phase") == manager.DONE and
                    tx.get("new" if rollback else "old") == entry["before"] and
                    (not rollback or tx["old"] == log[role]["before"]) and
                    tx["result"] == ("RITORNO" if rollback else "RINNOVATO"))
        if not completed():
            print("TLS avvio", name, flush=True)
            with measure(table, role, entry):
                tx = certificate_command(root, role, returning=rollback and tx.get("phase") == manager.DONE)
            adapters.save(progress, log)
        if not completed():
            raise TimeoutError
        expected = tx["old" if rollback else "new"]
        require(tx["new"] != tx["old"] and identity.fingerprint(leaf) == expected
                and runtime.ready(table, role, 10) == expected, "Foglia TLS inattesa")
        entry["done"] = True
        adapters.save(progress, log)
        print("TLS verificato", name, flush=True)

    for role in rows:
        change(role)
    change("postgres", True)
    print("TLS ritorno verificato", flush=True)


def rotate_authority(root):
    """Only timer invocations of controlla may start, advance or finish these transactions."""
    from tools.cert_autorenew import adapters, authority, identity, manager, runtime
    table = load(root/"new/tls.json")
    inv, rows = table["inventory"], table["rows"]
    require(inv["generation"] == root.name and Path(inv["root"]) == root/"new", "Generazione TLS inattesa")
    timer = "ouf-certificati.timer"
    owners = delegates(rows)
    require(set(owners) in ({"storage"}, {"storage", "r3-provider"}), "Delegati TLS inattesi")
    paths = {k: Path(rows[v]["files"][0]["path"]) for k,v in owners.items()}
    baseline, observed = root/"authority-start.json", root/"overlap-observed.json"
    if not baseline.exists():
        for row in rows.values():
            if row["adapter"] == "r3":
                for provider in row["names"]:
                    require(docker("inspect", "-f", '{{index .Config.Labels "ouf.lab"}}', provider)
                            == load(root/"owner"), "R3 del laboratorio richiesto")
        adapters.save(baseline, {k:d213.sha(path.read_bytes()) for k,path in paths.items()})
    config = dict(schema="ouf.certificate-settings.v1", author="prova generale",
                  date="2026-01-01T00:00:00Z", defaults={"frequencyMinutes":15},
                  rows={k:dict(days=3650, advance=3500, overlapDays=91) for k in ("ca", *owners.values())})
    manager.settings.resolve(rows, config)
    put(root/"new/certificate-settings.json", json.dumps(config).encode())
    run("systemctl", "start", timer)
    run("systemctl", "is-active", "--quiet", timer)
    before = load(baseline)
    tx = transaction(root, "ca")
    tls_reason(tx)
    delegated = {k:transaction(root, k) for k in owners}
    def complete(phase):
        return all(t.get("phase") == manager.DONE and t.get("caPhase") == phase and
                   t.get("force") is False and t.get("renewCA") is False for t in delegated.values())
    for name, row in dict(ca=tx, **{owners[k]:v for k,v in delegated.items()}).items():
        value = row.get("caPhase") or row.get("phase") or "attesa"
        if re.fullmatch("[a-z0-9-]+ [a-z-]+", name+" "+str(value)):
            print("TLS fase", name, value, flush=True)
    if not observed.exists():
        if tx.get("phase") != authority.HOLD or not complete("overlap"):
            raise TimeoutError("Attesa della doppia fiducia")
        require(tx["until"] > tx["latest"] and tx["old"] == inv["caSha256"], "Sovrapposizione TLS")
        after = {k:d213.sha(path.read_bytes()) for k,path in paths.items()}
        require(all(after[k] != before[k] for k in owners), "Autorità delegata invariata")
        adapters.save(observed, after)
        raise TimeoutError("Attesa del prossimo ciclo")
    if tx.get("phase") != manager.DONE or not complete("finished"):
        raise TimeoutError("Attesa del ritiro")
    require(tx["result"] == "RINNOVATO" and tx["new"] != tx["old"] == inv["caSha256"]
            and d213.sha((root/"new/ca.pem").read_bytes()) == tx["new"], "Autorità non sostituita")
    inv["caSha256"] = tx["new"]
    for role, row in rows.items():
        if row["adapter"] == "internal":
            actual = identity.validate(row, *(Path(f["path"]) for f in row["files"]))
            require(runtime.ready(table, role, 10) == actual, "Firma TLS")
    verified_delegates(root, table)
    run("systemctl", "stop", timer)
    print("Cambio autorità verificato", 1 + len(owners), flush=True)


def verified_delegates(root, table):
    from tools.cert_autorenew import manager
    after = load(root/"overlap-observed.json")
    for role, issuer in delegates(table["rows"]).items():
        tx = transaction(root, role)
        ca = Path(table["rows"][issuer]["files"][0]["path"])
        require(tx.get("phase") == manager.DONE and tx.get("caPhase") == "finished"
                and d213.sha(ca.read_bytes()) == after[role], "Ritiro delegato non verificato")


@contextmanager
def measure(table, role, entry):
    """Sample availability independently of the expected new fingerprint."""
    from threading import Event, Thread
    from tools.cert_autorenew.runtime import probe
    service = "onboarding" if role == "authorization" else role
    stop = Event()
    def sample():
        down = None
        while not stop.is_set():
            start = time.monotonic()
            try:
                probe(table, service)
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                if down is None:
                    down = start
            else:
                if down is not None:
                    entry["seconds"] += start-down
                    down = None
            stop.wait(0.25)
        if down is not None:
            entry["seconds"] += time.monotonic()-down
    watcher = Thread(target=sample)
    watcher.start()
    try:
        yield
    finally:
        stop.set()
        watcher.join()
        entry["seconds"] = round(entry["seconds"], 3)


def databases(root, cfg):
    draft = root/"draft"
    # First writer on the dedicated engine. Re-entry checks the same storage owner.
    expect(sea.g.run(load(draft/"storage.json")), "READY")
    install_code(code_root(root))
    install_tls(root, draft)
    directory = root/"new/postgres-tls"
    directory.mkdir(exist_ok=True)
    uid = load(root/"new/tls.json")["rows"]["postgres"]["files"][0]["uid"]
    os.chown(directory, 0, uid)
    directory.chmod(0o750)
    initial(root, "postgres", directory)
    with phase(6):
        peer = apply(root, "instance", instance, load(draft/"instance.json"), "READY")
    with phase(7):
        planned = generate(root, cfg, "planned", instanceReceipt=peer)
        receipts = {name:apply(root, "bootstrap-"+name, bootstrap, load(planned/("bootstrap-"+name+".json")), "CREATED")
                    for name in MODULES}
        created = generate(root, cfg, "created", instanceReceipt=peer, bootstrapReceipts=receipts)
        foundation.database_files(load(created/"d213.json"))
        return created


def addresses(site):
    a = site["access"]
    subnet = ipaddress.ip_network(site["postgres"]["subnet"])
    return {site["iamHost"]:str(subnet[40]), site["domain"]:str(subnet[12]), a["privateHost"]:str(subnet[11]),
            a["exchangeHost"]:str(subnet[11]), a["m8Host"]:a["m8Ip"]}


def hostnames(root, site):
    # Private mount namespace of this command only. Docker uses its own network aliases.
    require(os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt"), "Usare unshare --mount")
    hosts = root/"hosts"
    put(hosts, ("127.0.0.1 localhost\n"+"".join(f"{ip} {name}\n" for name,ip in addresses(site).items())).encode())
    run("mount", "--bind", hosts, "/etc/hosts")
    # module_release.postgres.application_identity uses PGSSLROOTCERT=system.
    run("mount", "--bind", root/"new/ca.pem", "/etc/ssl/certs/ca-certificates.crt")


def tls(root, directory, gid, *roles):
    put(directory/"ca.pem", (root/"new/ca.pem").read_bytes(), gid)
    for role in roles:
        initial(root, role, directory)


def start_iam(root, site, cfg, out, label):
    from prova_iam import realm, Lab
    folder = root/"new/iam"
    folder.mkdir(exist_ok=True)
    base = root/"new/clients"
    doc = realm(site, out, lambda role:key(base/role).decode())
    tls(root, folder, 1000, "iam")
    os.chown(folder, 0, 1000)
    folder.chmod(0o750)
    from tools.site_profile import keycloak
    peer = load(out/"d213.json")["instanceReceipt"]
    args = keycloak.prepare(site, peer, root, addresses(site)[site["iamHost"]], cfg["keycloak"], "lab", doc)
    container("iam", label, root.name+"-iam", args)
    lab = Lab(root, site)
    from scripts.a5.endpoints import issuer_key
    issuer_key(site, addresses(site)[site["iamHost"]])
    lab.iam_state(load(out/"authorization.json"))
    keycloak.verify(site, peer)


def provision(root, site, cfg, out):
    expect(sea.g.run(load(out/"storage.json")), "READY")
    from tools.site_profile import control
    control.prepare(site, Path(cfg["sources"]["gateway"]), root, lambda *args: tls(root, *args))
    foundation.provision(root/"new", Path(cfg["sources"]["gateway"]), out,
                         lambda *args: tls(root, *args))
    from scripts.a5 import evidence
    from types import SimpleNamespace
    host = SimpleNamespace(root=root/"new", draft=out, issue=lambda *args: tls(root, *args))
    evidence.prepare(host, load(out/"d213.json"))
    refresh(out)


def gateway(root, site, cfg, out, label):
    """729: replace this local APISIX adapter with promotion of gateway.json and its inverse."""
    import yaml
    a = site["access"]
    base = root/"new"
    storage = a["storage"]
    folder = Path(load(out/"m8-init.json")["root"])/"config"
    env = root/"gateway.env"
    keys = foundation.gateway_env(base, storage, folder, root, env)
    routes = load(out/"gateway.json")["resources"]
    for role, names in (("gateway",[a["privateHost"],a["exchangeHost"]]), ("public",[site["domain"]])):
        private = role == "gateway"
        # Same shape as the server: the Gateway holds every route, the ingress only forwards.
        rows = [dict(r["body"], id=r["id"]) for r in routes if r["kind"] == "routes"] if private \
            else foundation.ingress_rows(site, routes)
        require(rows, "Rotte "+role)
        folder = base/role
        folder.mkdir(exist_ok=True)
        # APISIX runs unprivileged. Give just this container access to its own files.
        os.chown(folder, 0, 636)
        folder.chmod(0o750)
        tls(root, folder, 636, role)
        config, cert = foundation.apisix(site, role, folder, names, rows, keys if private else [],
                                         None if private else a["privateHost"],
                                         addresses(site)[site["domain"]] if private else None)
        put(folder/"config.yaml", yaml.safe_dump(config).encode(), 636)
        put(folder/"apisix.yaml", (yaml.safe_dump(dict(routes=rows,ssls=[cert]))+"#END\n").encode(), 636)
        container(role, label, root.name+"-"+role, ["--network",root.name,*foundation.protections.cli(role, site["recovery"][role] << 20),"--ip",addresses(site)[names[0]],
            *(arg for name in names for arg in ("--network-alias",name)),*mount(folder,"/lab"),
            *([] if private else mount(base/"gateway","/upstream")),
            *foundation.apisix_mounts(folder, cfg["apisix"]), "--group-add","636",*(["--env-file",str(env)] if private else []),"--env","APISIX_STAND_ALONE=true","--entrypoint","/bin/sh",cfg["apisix"],
            "-ec",foundation.APISIX_START if private else foundation.PUBLIC_START])
    for name, port in ((a["privateHost"],a["privatePort"]), (site["domain"],site["gatewayPort"])):
        listening(root.name+("-gateway" if name == a["privateHost"] else "-public"), addresses(site)[name], port)


def listening(name, ip, port):
    """An invalid configuration ends the container at once. Say it here, not after every later wait."""
    for _ in range(30):
        try:
            socket.create_connection((ip, port), 2).close()
            return
        except OSError:
            state, code = run("docker","inspect","-f","{{.State.Status}} {{.State.ExitCode}}",name).split()
            require(state != "exited" or code in ("0","137","143"), "Servizio "+name.split("-")[-1]+" spento con codice "+code)
            time.sleep(1)
    raise TimeoutError("APISIX_NOT_LISTENING")


def start_control(root, site, label):
    from tools.site_profile import control
    # Standalone APISIX has no etcd. Its missing evidence remains UNKNOWN.
    units = control.units(site, root.name+"-gateway")
    for name, data in units.items():
        put(Path("/run/systemd/system")/name, data, mode=0o644)
        run("systemctl", "daemon-reload")
        run("systemctl", "start", name)
    control.observed(root/"new", time.time(), ("APISIX",))
    container("control", label, root.name+"-control", control.args(site))


def start_readers(root, out, label):
    from scripts.a5 import evidence
    from types import SimpleNamespace
    batch = load(out/"d213.json")
    host = SimpleNamespace(root=root/"new", docker=docker)

    def start(role, args, image, expected):
        reader = batch["readers"][role]
        return container(role, label, reader["container"], args)

    evidence.start(SimpleNamespace(h=host, start=start), batch, None)


def start_m8(root, site, cfg, out, label):
    container("m8", label, root.name+"-m8", foundation.m8_args(site, cfg["m8"], out))


def install(root, out, name):
    p = load(out/(name+".json"))
    result = apply(root, name, install_operation, p, "READY")
    save(root/(name+".receipt"), result)


def revoke(out, role):
    user = "read_"+role
    if role == "csv":
        role = "onboarding"
    peer = load(out/"d213.json")["instanceReceipt"]
    require(role in ("semantic", "onboarding", "udp", "ingestion") and instance.system_id(peer, peer["postgresCid"]) == peer["system"],
            "Destinazione lettore")
    sql = f"""SELECT 'REVOKE CONNECT ON DATABASE new_{role} FROM {user}'
        WHERE EXISTS (SELECT FROM pg_roles WHERE rolname='{user}') \\gexec
    """
    run(*instance.local(peer,peer["postgresCid"]), "-d","postgres",data=sql.encode())


@contextmanager
def reader(root, out, role):
    from tools.site_profile import ontopia_check
    batch = load(out/"d213.json")
    peer = batch["instanceReceipt"]
    require(peer == instance.approved(dict(instanceSha256=peer["planSha256"], journal=peer["journal"])),
            "PG receipt")
    cid = peer["postgresCid"]
    require(instance.system_id(peer, cid) == peer["system"], "PG identity")
    target = "onboarding" if role == "csv" else role
    receipt = batch["receipts"][target]
    db = receipt["database"]
    if role in ("udp", "ingestion", "csv"):
        import prova_percorso as pilot
        schema = "ouf_"+target
        query = dict(udp=ontopia_check.UDP+pilot.GENERATION, ingestion=ontopia_check.INGESTION,
                     csv=pilot.EXECUTION)[role]
        tables = sorted(set(re.findall(schema+r"\.([a-z0-9_]+)", query)))
        require(tables, "Tabelle osservatore")
    elif role == "semantic":
        schema = "ouf_sem"
        tables = sorted(set(re.findall(r"ouf_sem\.([a-z0-9_]+)", ontopia_check.HEAD)))
    else:
        schema = "ouf_authorization"
        tables = "bootstrap_latch superadmin_binding capability_descriptor_registry policy_bundle active_policy_bundle role_catalogue policy_draft permission_proposal".split()
    user = "read_"+role
    password = key(root/user).decode()
    require(db == "new_"+target and target in ("semantic","onboarding","udp","ingestion"), "Banca osservatore")
    sql = rf"""BEGIN;
    SELECT 'CREATE ROLE {user} LOGIN PASSWORD ''{password}''' WHERE NOT EXISTS
      (SELECT FROM pg_roles WHERE rolname='{user}') \gexec
    GRANT CONNECT ON DATABASE {db} TO {user};
    GRANT USAGE ON SCHEMA {schema} TO {user};
    GRANT SELECT ON {','.join(schema+'.'+t for t in tables)} TO {user};
    COMMIT;"""
    ip = docker("inspect","-f",'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',cid)
    service = root/(role+".conf")
    put(service, (f"[lab_{role}]\nhost={peer['container']}\nhostaddr={ip}\nuser={user}\n"
                  f"dbname={db}\npassword={password}\nsslmode=verify-full\nsslrootcert={root}/new/ca.pem\n").encode())
    try:
        run(*instance.local(peer,cid), "-d",db,data=sql.encode())
        os.environ["PGSERVICEFILE"] = str(service)
        yield
    finally:
        os.environ.pop("PGSERVICEFILE",None)
        revoke(out,role)


def permissions(root, site, out, initial=False, check=False, prepare_after=None):
    from prova_iam import Lab
    from tools.site_profile import authorization_step as step
    lab = Lab(root, site)
    plan = load(out/"authorization.json")
    require(ontopia.file_hash(out/"authorization.json") == load(out/"d213.json")["access"]["files"]["authorization.json"],
            "Piano Authorization")

    def snapshot():
        with reader(root, out, "onboarding"):
            return json.loads(run("psql","-XwqAt","-v","ON_ERROR_STOP=1","-d","service=lab_onboarding",
                                  "-f",HERE/"site_authorization.sql"))

    return align(root, lab, plan, snapshot, initial, check, prepare_after)


def align(root, lab, plan, snapshot, initial=False, check=False, prepare_after=None):
    from tools.site_profile import authorization_step as step

    def request(action):
        return step.administrative(action, lab.public, lab.bearer, lab.send)

    with step.wait_budget(root/"authorization.wait"):
        for _ in range(2*plan["confirmations"]+9):
            action = step.advance(plan, snapshot, lab.iam_state(plan), request,
                                  check=check or initial, prepare_after=prepare_after)
            op = action["action"]
            print("Authorization", op, flush=True)
            if op == "ALIGNED" or initial and op in ("PREPARE", "HUMAN_THS", "CHANGES_REQUESTED", "NEW_PREPARATION_REQUIRED"):
                return
            if check:
                raise TimeoutError
            if op in ("CHANGES_REQUESTED", "NEW_PREPARATION_REQUIRED"):
                raise TimeoutError
            lab.execute(action, plan)
        raise TimeoutError


def live(root, cfg, out):
    batch = load(out/"d213.json")
    with reader(root, out, "semantic"):
        return generate(root, cfg, "live", instanceReceipt=batch["instanceReceipt"], bootstrapReceipts=batch["receipts"])


def health(out, name):
    p = load(out/(name+".json"))
    rt = instance.Docker(p)
    doc = rt.inspect(p["container"])
    require(doc["Image"] == p["ci"]["imageId"] and doc["HostConfig"]["Memory"] == p["resilience"]["memory"]["limitBytes"],
            "Immagine o memoria "+name)
    if not doc["State"]["Running"]:
        raise TimeoutError
    ready = p["readiness"]
    for path in filter(None,(ready["path"], ready.get("functionsPath"))):
        code, raw = rt.probe(doc, path)
        if code not in ready["acceptStatus"] or "jsonStatus" in ready and json.loads(raw)["status"] != ready["jsonStatus"]:
            raise TimeoutError


def command_difference(command, raw):
    """First differing argv index (zero-based). Never decode or return child data."""
    expected = supervised_gate.command_line(command)[:-1].split(b"\0")
    actual = raw.removesuffix(b"\0").split(b"\0") if raw else []
    i = next((i for i, (a, b) in enumerate(zip(expected, actual)) if a != b),
             min(len(expected), len(actual)))
    before = expected[i] if i < len(expected) else b""
    after = actual[i] if i < len(actual) else b""
    delta = len(actual) - len(expected)
    if not i and after.rsplit(b"/", 1)[-1] in (b"sh", b"ash", b"dash", b"bash"):
        category = "SHELL"
    elif delta > 0 and actual[i+delta:] == expected[i:]:
        category = "EXTRA_OPTION" if after.startswith(b"-") else "EXTRA_ARGUMENT"
        keys = [arg.partition(b"=")[0] for arg in actual[i:i+delta]]
        if keys == [b"-Djavax.net.ssl.trustStore" + suffix for suffix in (b"", b"Type", b"Password")]:
            return dict(argument=i, category=category, optionGroup="TRUSTSTORE")
    elif delta < 0 and expected[i-delta:] == actual[i:]:
        category = "MISSING_OPTION" if before.startswith(b"-") else "MISSING_ARGUMENT"
    elif actual == expected:
        category = "TERMINATOR"
    elif before.startswith(b"-") or after.startswith(b"-"):
        category = "OPTION"
    elif not i or b"/" in before or b"/" in after:
        category = "PATH"
    else:
        category = "ARGUMENT"
    return dict(argument=i, category=category)


def process_failure(doc, command, row):
    """Second observation for diagnostics only. Never return procfs contents."""
    if not doc["State"]["Running"] or doc["State"]["Pid"] <= 0:
        return "STOPPED"
    entry = doc["Config"]["Entrypoint"]
    if not supervised_gate.is_supervised(entry):
        return "PROCESS"
    parent = Path("/proc", str(doc["State"]["Pid"]))
    try:
        state = supervised_gate.shell_state(parent, entry, command)
        if state != "admitted":
            return {None:"SUPERVISOR_COMMAND", "armed":"ARMED", "arming":"ARMING"}[state]
        child = supervised_gate.application(parent, command)
        if child is None:
            children = (parent/"task"/parent.name/"children").read_text().split()
            if not children:
                return "NO_CHILD"
            if len(children) != 1:
                return "MULTIPLE_CHILDREN"
            raw = (parent.parent/children[0]/"cmdline").read_bytes()
            if raw == supervised_gate.command_line(command):
                return "PROCESS_CHANGED"
            row["processDifference"] = command_difference(command, raw)
            launchers = ("java", "/opt/java/openjdk/bin/java")
            if command[0] in launchers and any(raw == supervised_gate.command_line([exe, *command[1:]])
                                               for exe in launchers if exe != command[0]):
                return "JAVA_LAUNCHER_PATH"
            return "CHILD_COMMAND"
        exe = os.readlink(child/"exe")
        if (exe if "/" in command[0] else Path(exe).name) != command[0]:
            return "EXECUTABLE"
        return "PROCESS_CHANGED"
    except OSError:
        return "PROCESS_UNAVAILABLE"


CODE = re.compile(
    r'"(status|DATABASE|IAM|catalog|selfcheck|selfcheckCause|AGENT_REQUESTS|CURRENT_RIGHTS|'
    r'FILE_STORAGE|PREVIEW_PAGES|ROW_CHANNEL)"\s*:\s*"(UP|DOWN|UNKNOWN|OUT_OF_SERVICE|READY|'
    r'WAITING|INVALID|PASSED|FAILED|VERIFIED|STARTUP|OFF|DISABLED|FAILING|CONFIG_INVALID|DATABASE|'
    r'SNAPSHOT|FRAME|IDENTITY_CONFLICT|DATABASE_ERROR|EVIDENCE_INVALID|CONFIG_DRIFT|RETRY_WAIT|PENDING)"')
COMPONENTS = {"db", "readinessState", "startup", "discoveryFrame", "ingestionReadiness", "acquisitionAuthorization"}
INGESTION_FAILURES = {"INGESTION_IAM_UNAVAILABLE":"IAM", "ING_DB_READINESS_FAILED":"DATABASE",
                      "ING_SCHEMA_COMPATIBILITY_FAILED":"SCHEMA"}


def health_diagnostic(code, raw):
    result = dict(http=code, codes=sorted({"=".join(m) for m in CODE.findall(raw.decode(errors="replace"))}))
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        return result
    components = body.get("components", body) if isinstance(body, dict) else None
    if isinstance(components, dict):
        failed = {name for name, part in components.items() if name in COMPONENTS
                  and isinstance(part, dict) and part.get("status") in ("DOWN", "OUT_OF_SERVICE", "UNKNOWN")}
        if "ingestionReadiness" in failed:
            details = components["ingestionReadiness"].get("details")
            reason = details.get("reason") if isinstance(details, dict) else None
            if isinstance(reason, str) and reason in INGESTION_FAILURES:
                failed.add(INGESTION_FAILURES[reason])
        if failed:
            result["notReady"] = sorted(failed)
    return result


def readiness(root, out):
    """What each running module answers: process, HTTP status and fixed codes only."""
    rows = []
    for name in MODULES:
        installed = root / ("live" if name == "mcp" else "created")
        path = next((p for p in (installed/(name+".json"), out/(name+".json")) if p.exists()), None)
        if path is None:
            continue
        row = dict(module=name)
        try:
            p = load(path)
            rt = instance.Docker(p)
            doc = rt.inspect(p["container"])
            row["process"] = rt.process(doc, gated=False)
            if not row["process"]:
                row["processFailure"] = process_failure(doc, p["gate"]["command"], row)
            for key in ("path", "functionsPath"):
                if p["readiness"].get(key):
                    code, raw = rt.probe(doc, p["readiness"][key])
                    row[key] = health_diagnostic(code, raw)
        except Exception as exc:
            row["error"] = type(exc).__name__
        rows.append(row)
    return rows


def separation(root, site, label):
    origin = site["origin"]
    require(origin.keys() == {"image", "networkId"}, "Origine non vuota")
    require(sea.g.predecessor(site["access"]["storage"]) is None, "Archivio con predecessore")
    net, = json.loads(docker("network","inspect",root.name))
    require(net["Id"] == origin["networkId"] and net["Internal"], "Rete cambiata")
    found = set()  # Report everything at once. One rehearsal costs half an hour.
    for cid in net["Containers"]:
        networks, mounts = json.loads(docker("inspect","-f",
            '[{{json .NetworkSettings.Networks}},{{json .Mounts}}]',cid))
        who = net["Containers"][cid]["Name"].removeprefix(root.name+"-")
        if set(networks) != {root.name}:
            found.add("Altra rete "+who)
        for m in mounts:
            if m["Type"] == "volume":
                if m.get("Name") != site["postgres"]["volume"]:
                    found.add("Volume estraneo "+who+" "+m["Destination"].replace("/", " "))
            elif Path(m["Source"]).is_relative_to(root/"old"):
                found.add("Accesso origine "+who)
    require(not found, " ".join(sorted(found)))


def verified_authority(root, site):
    from tools.cert_autorenew import manager
    tx = transaction(root, "ca")
    require(tx.get("phase") == manager.DONE and tx.get("result") == "RINNOVATO"
            and tx["old"] == site["files"]["ca.pem"] != tx["new"]
            and tx["new"] == d213.sha((root/"new/ca.pem").read_bytes()), "Passaggio CA non verificato")
    verified_delegates(root, load(root/"new/tls.json"))
    return tx["new"]


def check(root, site, cfg, label):
    from tools.site_profile import ontopia_check
    out = root/"live"
    def m8():
        from tools.cert_autorenew.runtime import ready
        table = load(root/"new/tls.json")
        table["inventory"]["caSha256"] = verified_authority(root, site)
        ready(table, "m8", 5)
        ready(table, "control", 5)

    def publication():
        batch = load(out/"d213.json")
        delivery = batch["ontopia"]
        with reader(root,out,"semantic"):
            observed = ontopia_check.publication(dict(site,bootstrapReceipts=batch["receipts"]), "lab_semantic", delivery)
        require(all(delivery[k] == v for k,v in observed.items()), "Catalogo cambiato")

    checks = {name:lambda name=name:health(out if name=="mcp" else root/"created",name) for name in MODULES}
    def postgres():
        from tools.site_profile import keycloak
        peer = load(out/"d213.json")["instanceReceipt"]
        keycloak.verify(site, peer)
        require(instance.system_id(peer,peer["postgresCid"]) == peer["system"] != peer["sourceSystem"], "PostgreSQL")

    def storage():
        profile = load(out/"storage.json")
        folder = Path(profile["root"])
        sea.g.site.configure(folder/"site.json")
        doc = load(folder/profile["configDir"]/"s3.json")
        sea.g.verify(profile,doc,False)

    def collaudo():
        # Gli ingressi del banco sono standalone. Confrontare i file installati
        # senza attribuire al risultato il valore di una lettura Admin APISIX.
        from tools.collaudo import checks as audit
        from tools.collaudo.readers import Installed
        from tools.collaudo.report import Report, display
        src = Installed(root, bench=True)
        report = Report("configurazione installata")
        with report.reading(2, "file Gateway"):
            audit.routes(src, report, files_only=True)
        with report.reading(6, "deposito"):
            audit.storage(src, report)
        with report.reading(7, "protezioni contenitori"):
            audit.containers(src, report)
        doc = report.result()
        display(doc)
        if doc["codice"] == 2:
            raise ValueError("Configurazione diversa dalla distinta")
        if doc["codice"] == 75:
            raise TimeoutError

    checks.update(configurazione_installata=collaudo, postgres=postgres, seaweedfs=storage, M8_TLS=m8, gateway=lambda:site_access.live(
                      site, root/"new", successor=verified_authority(root, site)),
                  tokens=lambda:refresh(root/"created"), authorization=lambda:permissions(root,site,out,check=True),
                  catalogo=publication, separazione=lambda:separation(root,site,label))
    missing = []
    for name, probe in checks.items():
        try:
            probe()
            print("OK",name)
        except Exception as exc:
            # Our own messages are fixed texts. Any other exception shows only its type.
            reason("manca "+name+" "+type(exc).__name__+" "+(str(exc) if type(exc) is ValueError
                   or type(exc) is TimeoutError and re.fullmatch("HTTP_[A-Z0-9_]{1,60}", str(exc)) else ""))
            missing.append(exc)
    print("Ricevute Ingestion/UDP verificabili con ontopia_check dopo la prima pratica CSV.")
    if any(isinstance(exc,ValueError) for exc in missing):
        raise ValueError("Verifiche discordanti")
    if missing:
        raise TimeoutError


def stop(root, label):
    unit = "ouf-"+root.name+"-collector.service"
    if (Path("/run/systemd/system")/unit).exists():
        run("systemctl", "stop", unit)
    if (root/"authority-start.json").exists():
        run("systemctl", "stop", "ouf-certificati.timer")
        run("systemctl", "stop", "ouf-certificati.service")
    for name in reversed(MODULES):
        path = root/(name+".approval")
        if path.exists():
            stop_label("ouf.install.plan="+load(path)["stamp"])
    stop_label(label)
    owner = root/"new"/root.name/"owner.json"
    if owner.exists():
        stop_label(sea.g.LABEL+"="+load(owner)["nonce"])
    if (root/"instance.approval").exists():
        stop_label("ouf.postgres.plan="+load(root/"instance.approval")["stamp"])


def main():
    if sys.argv[1:] == ["--modello"]:
        print(json.dumps(template(),indent=2))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=STEPS)
    parser.add_argument("--name", required=True)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--prepare-after", help="ID della scheda conclusa da sostituire")
    args = parser.parse_args()
    import fcntl
    root = lab_root(args.name)
    os.umask(0o077)
    require(os.geteuid() == 0 and root.resolve() == root and not root.is_relative_to(REPO), "Radice laboratorio")
    if args.step == "raccogli":
        require(args.input and not args.input.resolve().is_relative_to(REPO), "Directory CI esterna")
        root.mkdir(exist_ok=True)
    sea.g.site.secure_directory(root)
    require(root.stat().st_mode & 0o077 == 0, "Directory non privata")
    with (root/"lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.step == "raccogli":
            with phase(3):
                collect(root,args.input,load(args.input/"ci.json"))
            return
        cfg = load(root/"lock.json")
        require("ouf.rehearsal="+args.name in (json.loads(docker("info","-f","{{json .Labels}}")) or []),
                "Serve Docker Engine dedicato con etichetta ouf.rehearsal="+args.name)
        if not (root/"owner").exists():
            save(root/"owner",secrets.token_hex(16))
        label = "ouf.lab="+load(root/"owner")
        if args.step == "spegni":
            return stop(root,label)
        if args.step == "prepara":
            if not (root/"new/inbox/sito.json").exists():
                prepare(root,cfg,label)
            return
        site = load(root/"new/inbox/sito.json")
        if args.step == "distinta":
            with phase(1):
                generate(root,cfg,"draft")
            return
        hostnames(root,site)
        if (root/"created").is_dir():
            for role in ("onboarding","semantic","udp","ingestion","csv"):
                if role in ("onboarding","semantic") or (root/("read_"+role)).exists():
                    revoke(root/"created",role)
        if args.step == "accendi":
            out = databases(root,cfg)
            with phase(4):
                start_iam(root,site,cfg,out,label)
            with phase(5):
                provision(root,site,cfg,out)
            with phase(11):
                gateway(root,site,cfg,out,label)
            with phase(10):
                install(root,out,"onboarding")
        elif args.step == "permessi":
            out = root/"created"
            with phase(12):
                permissions(root,site,out,initial=True)
            with phase(13):
                install(root,out,"semantic")
            with phase(14):
                for name in ("udp","ingestion"):
                    install(root,out,name)
            with phase(15):
                refresh(out)
                permissions(root,site,out,prepare_after=args.prepare_after)
            with phase(16):
                start_readers(root,out,label)
                start_control(root,site,label)
                start_m8(root,site,cfg,out,label)
            with phase(17):
                final = live(root,cfg,out)
            with phase(16):
                refresh(final)
                install(root,final,"mcp")
            # All client namespaces now exist. Run the same control as the boot timer.
            control = subprocess.run([root/"ouf-certificati", "controlla"], timeout=600)
            for name, row in load(root/"new/tls.json")["rows"].items():
                if row["adapter"] == "internal":
                    tls_reason(transaction(root, name))
            require(control.returncode in (0, 75), "Controllo TLS iniziale")

        elif args.step == "rinnova":
            if not (root/"authority-start.json").exists():
                rotate(root)
            rotate_authority(root)
        elif args.step == "controlla":
            check(root,site,cfg,label)
        elif args.step == "sentinelle":
            import prova_sentinelle
            verified_authority(root, site)
            prova_sentinelle.run(root, site, sys.modules[__name__])
        elif args.step == "percorso":
            import prova_percorso
            verified_authority(root, site)
            from tools.collaudo import checks as audit
            from tools.collaudo.report import Report, display
            report = Report("percorso")
            from prova_iam import Lab
            from tools.collaudo.readers import Installed
            from tools.collaudo.rotation import rotation
            from tools.collaudo.wire import Patience
            with rotation(Installed(root, bench=True), Lab(root, site), Patience()):
                audit.human(report, prova_percorso.run(root, site, reader, refresh, phase))
            doc = report.result()
            display(doc)
            require(doc["codice"] == 0, "Verificare il percorso umano")
            print("Fine", contract.digest(load(root/"live/d213.json")), report.pins["lotto"], flush=True)


def reason(text):
    print("Motivo",re.sub(r"[^A-Za-z0-9 ._—àèéìòù'-]"," ",re.sub(r"[0-9A-Za-z+/=_-]{24,}",
          lambda m: m[0] if re.fullmatch("[A-Za-z_]+|HTTP_[0-9]{3}_[A-Z_]+",m[0]) else "[omesso]",text))[:200],flush=True)


def position(exc):
    """Where it stopped: our own frames and a reason without values."""
    import traceback
    stage = "avvio"
    for frame in traceback.extract_tb(exc.__traceback__):
        path = Path(frame.filename)
        if path.is_relative_to(Path(__file__).resolve().parents[2]):
            if path.name == "prova_percorso.py" and frame.name.isidentifier():
                stage = frame.name
            print("Posizione",path.name,frame.lineno,type(exc).__name__,flush=True)
    if sys.argv[1:2] == ["sentinelle"]:
        reason("Verifica sentinelle non superata")
        return
    if sys.argv[1:2] == ["percorso"]:
        reason(("Attesa servizio " if isinstance(exc, (OSError,subprocess.TimeoutExpired)) else "Verifica percorso ")+stage)
        return
    if isinstance(exc, TimeoutError) and prova_postgres.RECORD.fullmatch(str(exc)):
        reason(str(exc))
        return
    # Our own TimeoutError carries a code. Every other OSError may quote a path.
    code = str(exc) if isinstance(exc, TimeoutError) and re.fullmatch("[A-Z_]{1,60}", str(exc)) else ""
    reason(code if isinstance(exc,(OSError,subprocess.SubprocessError)) else str(exc))


if __name__ == "__main__":
    started = time.monotonic()
    try:
        main()
    except (OSError,subprocess.TimeoutExpired,generation.Retry,contract.Held) as exc:
        position(exc)
        if isinstance(exc,contract.Held) and not generation.transient(exc):
            sys.exit(2)
        print("Attesa, ripetere lo stesso passo",type(exc).__name__,getattr(exc,"filename",None))
        sys.exit(75)
    except Exception as exc:
        position(exc)
        sys.exit(2)
    finally:
        if sys.argv[1:2] and sys.argv[1] in STEPS:
            print(sys.argv[1], round(time.monotonic()-started,1), "s", file=sys.stderr)
