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
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from tools.module_release import bootstrap, contract, generation, instance, install_operation, supervised_gate
from tools.row_model_profiles import load, require
from tools.site_profile import access, d213, ontopia
from tools.site_profile.recovery import check_memory, limits
from tools.site_profile import foundation
from tools.site_profile.foundation import (certificate_inputs, delegates, expect, key,
                                           put, refresh, tls_units)
from scripts.a5 import machine, endpoints, evidence, services
from tools.site_profile.evidence import PROFILES as READERS
import seaweed_generation as sea
import site_access
import prova_postgres
from tools.site_profile import first_site, first_features
from scripts.a5 import artifacts, diagnostics
from tools.site_profile.first_site import gateway_defaults
from scripts.a5.artifacts import run, docker, weed_image, copy_pin, schema_proof, WEED

SOCKET = "/var/run/docker.sock"
MODULES = d213.MODULES
ETCD_SUBNET = "172.29.233.0/24"
STEPS = "raccogli prepara distinta accendi permessi rinnova controlla percorso sentinelle estensioni spegni".split()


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

def template(*, functional=False):
    # Dedicated runner, including both readers and the isolated etcd. Keep check_memory mandatory.
    return dict(artifacts.publisher_inputs(functional=functional),
                recovery=dict(iam=1024, reserveMiB=1024),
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


def typed_columns(content):
    """Compile against the same verified Spring Boot JAR that will be installed."""
    from tools.site_profile.csv_limits import TYPED_COLUMNS
    with tempfile.TemporaryDirectory() as work, zipfile.ZipFile(io.BytesIO(content)) as jar:
        for name in jar.namelist():
            if name.startswith("BOOT-INF/classes/") or name.startswith("BOOT-INF/lib/") and name.endswith(".jar"):
                jar.extract(name, work)
        # ReaderProcess recognizes BOOT-INF URLs as a packaged Spring application.
        # Use the exploded classpath for its disposable Excel reader.
        (Path(work)/"BOOT-INF").rename(Path(work)/"app")
        cp = os.pathsep.join((".", "app/classes", "app/lib/*"))
        run("javac", "-J-Xmx128m", "-proc:none", "-cp", cp, "-d", ".", HERE/"TypedColumns.java", cwd=work)
        result = run("java", "-Xmx128m", "-XX:ActiveProcessorCount=2", "-cp", cp,
                     "it.comune.trieste.ouf.onboarding.application.TypedColumns", str(TYPED_COLUMNS), cwd=work)
        require("accettano 512 colonne" in result, "Limite tipizzato CSV o Excel discordante")
        print(f"Motivo CSV e Excel accettano {TYPED_COLUMNS} colonne. "
              f"Con {TYPED_COLUMNS+1} colonne il file viene rifiutato. Dividi la tabella in file più piccoli.")


def collect(root, source, cfg):
    artifacts.collect(root, source, cfg, run=run, inspect_onboarding=typed_columns)
    # Same derived inventory as the offline kit, alongside the unmodified tracked sources.
    gateway = Path(cfg["sources"]["gateway"])
    save(gateway/"control-endpoints.json", artifacts.control_inventory(cfg))


def certificates(root, site, pg_uid):
    base = root/"new"
    pki = root/"pki"
    if first_features.live_catalog(site):
        from tools.cert_autorenew.table import issuer_path
        pki = Path(issuer_path(root.name)).parent
        pki.parent.mkdir(mode=0o700,exist_ok=True)
        machine.seed.trusted(pki.parent)
        # Never adopt an existing site authority on a disposable runner.
        marker = root/"autorita.json"
        if not marker.exists():
            require(not os.path.lexists(pki), "Autorita estranea")
            save(marker,load(root/"owner"))
        require(load(marker) == load(root/"owner"), "Autorita cambiata")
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
    for name, (raw, gid) in machine.materials(site["access"]["iamKind"], existing=base,
                                                meaning=first_features.live_catalog(site)).items():
        put(base/name, raw, gid, 0o440 if gid else 0o400)


def network(name, subnet, label):
    if not docker("network", "ls", "-q", "--filter", "name=^"+name+"$"):
        docker("network", "create", "--internal", "--label", label, "--subnet", subnet, name)
    net, = json.loads(docker("network", "inspect", name))
    require(net["Internal"] and net["Labels"].get("ouf.lab") == label.split("=")[1]
            and net["IPAM"]["Config"][0]["Subnet"] == subnet, "Rete estranea")
    return net["Id"]


def prepare(root, cfg, label):
    base = root/"new"
    sea.g.verify_empty(base / root.name)
    (base/"journal").mkdir(exist_ok=True)
    prefix = root.name
    subnet = ipaddress.IPv4Network(cfg.get("subnet", "172.29.232.0/24"))
    require(subnet.is_private and subnet.prefixlen == 24, "Rete privata /24")
    require(not subnet.overlaps(ipaddress.IPv4Network(ETCD_SUBNET)), "Rete etcd separata")
    pg = cfg["postgres"]
    weed = cfg.get("weed", WEED)
    if "weed" in cfg:
        require(weed == weed_image(), "SeaweedFS")
    for image in (pg, weed, cfg["keycloak"], cfg["apisix"], cfg["etcd"], cfg["m8"], cfg["control"]):
        require(contract.matches(contract.IMAGE, image) and
                docker("image", "inspect", "-f", "{{.Id}}", image) == image, "Immagine locale")
    proof = schema_proof(root, cfg)
    net = network(prefix, str(subnet), label)
    aux = prefix+"-store"
    deposit = cfg.get("storageSubnet", "172.29.234.0/24")
    # Docker refuses overlapping networks with the same answer as a passing fault.
    require(not any(ipaddress.IPv4Network(deposit).overlaps(other) for other in
                    (subnet, ipaddress.IPv4Network(ETCD_SUBNET))), "Rete del deposito separata")
    storage_id = network(prefix+"-s3", deposit, label)
    save(root/"networks.json", {prefix:net, aux:network(aux, ETCD_SUBNET, label), prefix+"-s3":storage_id})
    recovery = dict(cfg["recovery"], etcd=dict(name=prefix+"-etcd", port=2379, network=aux, memoryMiB=256))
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
    settings = dict(zone=prefix+".test", nativeMode="disabled", nativeSources={}, tenant="lab", realm="lab",
                    observer="lab_reader", adminRole="admin-lab", reviewOffice="data", owner="office", operatorRole="operator")
    modules = cfg["modules"]
    if cfg.get("meaningVerification"):
        settings["liveCatalog"] = catalog_parameters()
        # The catalogue pair costs 1664 MiB and the runner has 16 GiB. Measured use stays the proof.
        from tools.site_profile.minima import BENCH
        modules = {name:dict(row,memoryMiB=min(row["memoryMiB"],BENCH.get(name,row["memoryMiB"])))
                   for name,row in modules.items()}
    site = first_site.make(base, prefix, prefix, dict(cfg, modules=modules, weed=weed, subnet=str(subnet), storageSubnet=deposit, recovery=recovery), proof, origin, jdk, int(pg_uid),
                           code_root(root).as_posix(), base/"inbox", settings)
    if first_features.live_catalog(settings):
        from scripts.a5.consegna import bind_catalog
        policy = load(root/"policy.json")
        bind_catalog(site,policy,settings["liveCatalog"],cfg,[],dict(main=str(subnet),etcd=ETCD_SUBNET,storage=deposit))
        ontopia.initial(site,policy)
        save(root/"policy-site.json",policy)
    site["access"]["storage"]["networkId"] = storage_id
    certificates(root, site, int(pg_uid))
    mirror = ontopia.stage(Path(cfg["snapshot"]).resolve(), base, load(policy_file(root)))
    for path in [mirror, *mirror.rglob("*")]:
        os.chown(path, 0, MODULES["semantic"][0])
        path.chmod(0o550 if path.is_dir() else 0o440)
    if not (root/"date").exists():
        save(root/"date", datetime.now(timezone.utc).isoformat())
    site = first_site.issue(site, datetime.fromisoformat(load(root/"date")))
    save(base/"inbox/sito.json", site)
    return site


def policy_file(root):
    # The delivered policy never changes. The one completed for this site has its own name.
    site = root/"policy-site.json"
    return site if site.exists() else root/"policy.json"


def catalog_parameters():
    # Only the synthetic inventory, never the default national destinations.
    from tools.ontopia_egress import live
    config = live.read(REPO/"ops/live-catalog.example.json")
    import prova_catalogo as cat
    params = {k:config["fence"][k] for k in ("resolver","uplink","exclude_cidrs","catalogs")}
    params.update(resolver=cat.DNS,uplink=cat.UPLINK)
    entry, = params["catalogs"]
    entry.update(ca=cat.CA,authority="HIGH")
    probe = load(REPO/"tests/fixtures/catalog-lab.json")["probe"]
    config["semantic"][entry["id"]].update({"min-matched-words":1, "probe-term":probe,
                                           "probe-resource":entry["namespaces"][0]+probe})
    return dict(params, bridge=config["bridge"], semantic=config["semantic"], settings=config["settings"],
                scope=config["gateway"]["scope"],quota=config["gateway"]["quota"])


def catalog_binding(root):
    """Use the same JAR and local snapshot, without starting a service or acquiring tokens."""
    from tools.ontopia_egress import live, projection
    from tools.site_profile.ontopia_refresh import builder
    draft = root/"draft"
    batch = load(draft/"d213.json")
    delivery = batch["ontopia"]
    if "liveFiles" in delivery:
        from tools.site_profile import catalogues
        site = load(root/"new/inbox/sito.json")
        config = catalogues.configuration(site)
        files = projection.files(config)
        providers = projection.providers(config)
        require(providers["source-policy"] == "MIRROR_THEN_LIVE" and providers["ontopia-mirror"]["enabled"]
                and not providers["schema-gov"]["enabled"] and not first_features.enabled("publication")
                and delivery["liveFiles"] == {k:d213.sha(v) for k,v in files.items()}
                and all((draft/k).read_bytes() == v for k,v in files.items())
                and delivery["policy"]["liveCatalogues"] == config["fence"]["catalogs"],
                "LIVE_CATALOG_CONFIGURATION_INVALID")
        return
    source = (batch["modules"]["semantic"]["ci"], delivery["jarSha256"])
    jar = builder(root/"new", batch, source)
    config = live.read(REPO/"ops/live-catalog.example.json")
    raw = (draft/"semantic.properties").read_bytes()
    files = projection.files(config)
    supplied = {line.partition(b"=")[0] for line in files["live.properties"].splitlines()}
    supplied.add(b"spring.config.import")
    mixed = b"".join(line for line in raw.splitlines(keepends=True) if line.partition(b"=")[0] not in supplied)
    mixed += d213.properties_bytes({"spring.config.import": projection.IMPORT})
    frame = ontopia.calculate(jar, mixed, delivery["policy"]["search"], live=files)
    require(frame != delivery["frame"], "Inventario cataloghi assente dal frame Semantic")


def generate(root, cfg, phase, **extra):
    print("Profili",phase,flush=True)
    inbox = root/"new/inbox"
    path = inbox/"sito.json"
    if extra:
        site = dict(load(path), **extra)
        path = inbox/("sito-"+phase+".json")
        save(path, site)
    out = root/phase
    cmd = ["--require-access", "--ontopia", policy_file(root),
           "--authorization-sources", *(cfg["sources"][k] for k in ("onboarding", "mcp", "gateway"))]
    if phase == "live":
        cmd.extend(["--semantic-service", "lab_semantic"])
    baseline = None if phase == "draft" else load(root/"draft/d213.json")["ontopia"]
    said = io.StringIO()
    with contextlib.redirect_stderr(said):
        result = d213.main(list(map(str, [*cmd, path, out])), baseline_frame=baseline, propagate=True, bench=True)
    for line in said.getvalue().splitlines()[-3:]:
        code = diagnostics.code(line.rsplit("(", 1)[-1].removesuffix(")"))
        if code:
            reason(code)
        elif line in diagnostics.MESSAGES:
            print("Motivo", line, flush=True)
    if result == 75:
        raise TimeoutError
    require(result == 0, "Generazione "+phase)
    memory = limits(load(out/"d213.json")["recovery"])
    from tools.site_profile.minima import catalog_mib
    print("Limiti contenitori MiB", (sum(memory["memoryBytes"].values()) >> 20) + catalog_mib(load(path)))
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
    producers = foundation.token_units(files)
    units = set(tls_units(files, json.loads(tls)["rows"])) | producers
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
        if re.fullmatch(r"tokens-[a-z0-9-]+\.json", name):
            put(root/"new"/name, approved(name))
        if re.fullmatch("prova-tls-[a-z0-9-]+", name):
            put(lib/name, approved(name), mode=0o700)
    for name in units:
        require(not any((Path(p)/name).exists() for p in ("/etc/systemd/system", "/usr/lib/systemd/system")),
                "Unità già installata")
        data = approved(name)
        if not (root/"autorita.json").exists():
            data = data.replace(f"/etc/ouf/{root.name}/issuer.key".encode(), os.fsencode(root/"pki/issuer.key"))
            data = data.replace(f"ReadWritePaths=/etc/ouf/{root.name} ".encode(),
                                b"ReadWritePaths="+os.fsencode(root/"pki")+b" ")
            data = data.replace(f"-/etc/ouf/{root.name} ".encode(), b"-"+os.fsencode(root/"pki")+b" ")
        if name in producers and name.endswith(".service"):
            # systemd starts outside the rehearsal's mount namespace.
            data += b"BindReadOnlyPaths="+os.fsencode(root/"hosts")+b":/etc/hosts\n"
        elif name == "ouf-certificati.timer":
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
    roles = {*MODULES, *READERS, "control", "gateway", "m8", "postgres", "authorization", "public", "iam", "ca", "root"}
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
    diagnostics.check_child(result, pending=True)
    return tx


def initial(root, role, directory):
    foundation.initial(root/"new", role, directory, lambda: transaction(root, role),
                       lambda: certificate_command(root, role, "--iniziale"))


def rotate(root):
    from tools.cert_autorenew import adapters, identity, manager, runtime
    table = load(root/"new/tls.json")
    rows = {k:v for k,v in table["rows"].items() if v["adapter"] == "internal"}
    require({*READERS, "postgres", "iam"} <= rows.keys() and table["inventory"].get("iamPostgres") is True,
            "Inventario rinnovo lettori e IAM PostgreSQL incompleto")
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
    services.start_timer(timer)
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


def infrastructure(root):
    draft = root/"draft"
    # First writer on the dedicated engine. Re-entry checks the same storage owner.
    expect(sea.g.run(load(draft/"storage.json")), "READY")
    install_code(code_root(root))
    install_tls(root, draft)
    for role in ("postgres", "iam", "gateway", "public"):
        spec = load(root/"new/tls.json")["rows"][role]["files"][0]
        directory = Path(spec["path"]).parent
        directory.mkdir(exist_ok=True)
        os.chown(directory, 0, spec["uid"])
        directory.chmod(0o750)
        if role == "postgres":
            initial(root, role, directory)
        else:
            tls(root, directory, spec["uid"], role)


def databases(root, cfg):
    draft = root/"draft"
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
    ips = first_site.addresses(site["postgres"]["subnet"], ETCD_SUBNET)
    return {site["iamHost"]:ips["iam"], site["domain"]:ips["public"], a["privateHost"]:ips["gateway"],
            a["exchangeHost"]:ips["gateway"], a["m8Host"]:a["m8Ip"]}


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


class Laboratory(endpoints.Services):
    """Same A5 endpoints on the dedicated bridge. No socket on the runner uplink."""
    def __init__(self, root, site, cfg, label):
        def engine(operation, *args):
            if operation == "create":
                args = ("--label", label, *args)
            return docker(operation, *args)
        from prova_iam import RETURN
        base = root/"new"
        work = base/"servizi"
        work.mkdir(mode=0o700, exist_ok=True)
        host = SimpleNamespace(
            root=base, work=work, site=site, draft=root/"draft", created=root/"created",
            plan=contract.digest([label, site]), docker=engine, issue=lambda *args: tls(root, *args),
            c=dict(network=site["postgres"]["network"], generation=root.name, iamKind=site["access"]["iamKind"]),
            cfg=dict(images=cfg, sources=cfg["sources"], iam=dict(callback=RETURN, admin="lab"), addresses=first_site.addresses(site["postgres"]["subnet"], ETCD_SUBNET)),
            a2=dict(gateway=first_site.gateway_admin(site)),
            machine_done=dict(reti=load(root/"networks.json")), state=dict(done={}))
        super().__init__(host)
        self.lab = root

    def expose(self, role, ip, port):
        host = self.s["iamHost"] if role == "iam" else self.s["domain"]
        require(host.endswith(".test") and addresses(self.s)[host] == ip and
                port == self.s["iamPort" if role == "iam" else "gatewayPort"], "Ingresso fuori laboratorio")

    def realm(self, callback):
        return foundation.realm(self.s, self.h.draft, lambda role:key(self.root/"clients"/role).decode(), callback)

    def start(self, role, args, image, expected):
        path = self.lab/(role+".cid")
        if path.exists():
            previous = load(path)
            require(expected in (None, previous), "Identita cambiata "+role)
            expected = previous
        cid = super().start(role, args, image, expected)
        save(path, cid)
        return cid

    def gateway(self):
        done = self.h.state["done"]
        done["etcd"] = self.etcd(None)
        done["gateway"] = self.apisix(True, None)

    def readers(self):
        receipt = self.lab/"lettori.json"
        expected = load(receipt) if receipt.exists() else None
        save(receipt, evidence.start(self, load(self.h.created/"d213.json"), expected))


def verify_readers(root, batch, observe=None):
    receipts = load(root/"lettori.json")
    evidence.verify(SimpleNamespace(docker=docker), batch, receipts)
    ids = {r["cid"] for r in receipts.values()}
    require(len(ids) == len(READERS), "Identita lettori non distinte")
    ctx = evidence.gateway_context(root/"new")
    for row in batch["readers"].values():
        evidence.check_reader(row, ctx, observe)
    return ids


def strict_differences(resources, get, matches, differences):
    lines = []
    for item in resources:
        live = get(item)
        if not matches(item["kind"], live, item["body"]):
            fields = [re.sub(r"[^A-Za-z0-9_.$\[\]-]", "_", path.split(":")[0])[:80]
                      for path in differences(live, item["body"], exact=True)[:4]]
            lines.append(f"{item['kind']}/{item['id']} campi={','.join(fields)}")
    return lines


def publish(root, site, out, stage):
    """A2 selectors and relay. Use the ordinary installation policy in both stages."""
    tools = REPO/"tools"
    sys.path[:0] = [str(tools/"privileged_executor"), str(tools)]
    try:
        from gateway_admin import connect
        from gateway_operation import (chatbot_routes, publish_ingress, conforms, body_of, uninstalled_services,
                                       window_matches, field_differences)
    finally:
        del sys.path[:2]
    profile = first_site.gateway_admin(site)
    require(site["domain"].endswith(".test") and stage in ("AVVIO", "APERTO"), "Pubblicazione laboratorio")
    bundle = load(out/"gateway.json")
    require(ontopia.file_hash(out/"gateway.json") == load(out/"d213.json")["access"]["files"]["gateway.json"],
            "Impronta Gateway")
    resources = bundle["resources"]
    chatbot_routes(bundle, profile["values"], stage, uninstalled_services(root) if stage == "AVVIO" else ())
    relay = foundation.ingress_rows(site, resources, stage=stage)
    require(relay, "Nessun ingresso pubblico")
    from tools.site_profile import first_features
    if first_features.enabled("csvPublicLinks"):
        public = {row["id"] for row in relay}
        require(("public-open-data-object-refusal" in public) == (stage == "APERTO")
                and not any(rid.startswith(("row-model-udp-onboarding-references", "row-model-reference-definitions",
                                               "ths-reference-doubts-")) for rid in public), "Esposizione pubblica discordante")
    with connect(profile) as (admin, identity):
        require(identity["cid"] == load(root/"gateway.cid"), "Gateway sostituito")
        for item in resources:
            current = admin.get(item)
            if not conforms(current, item["body"]):
                admin.write(item, item["body"])
        active = admin.list_routes()
        wanted = {r["id"]:r["body"] for r in resources if r["kind"] == "routes"}
        require(active.keys() == wanted.keys() and all(conforms(body_of(active[k]), body)
                for k, body in wanted.items()), "Rotte Gateway discordanti")
        # The installer refuses every field APISIX adds or rewrites. Name them all in one run, never their values.
        different = strict_differences(resources, admin.get, window_matches, field_differences)
        for line in different:
            print("Motivo Gateway", line, flush=True)
        require(not different, "Risorse Gateway diverse da quelle scritte")
    publish_ingress(dict(path=str(root/"new/public/apisix.yaml")), relay, site["domain"])


def install(root, out, name):
    # Readers hold sessions on these databases. Like the installer, do not plan an accepted module again.
    if (root/(name+".receipt")).exists() and any((root/(role+".cid")).exists() for role in READERS):
        return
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
    sql = rf"""SELECT 'ALTER ROLE {user} NOLOGIN PASSWORD NULL'
        WHERE EXISTS (SELECT FROM pg_roles WHERE rolname='{user}') \gexec
    SELECT 'REVOKE CONNECT ON DATABASE new_{role} FROM {user}'
        WHERE EXISTS (SELECT FROM pg_roles WHERE rolname='{user}') \gexec
    """
    run(*instance.local(peer,peer["postgresCid"]), "-d","postgres",data=sql.encode())


@contextmanager
def reader(root, out, role):
    batch = load(out/"d213.json")
    peer = batch["instanceReceipt"]
    require(peer == instance.approved(dict(instanceSha256=peer["planSha256"], journal=peer["journal"])),
            "PG receipt")
    cid = peer["postgresCid"]
    require(instance.system_id(peer, cid) == peer["system"], "PG identity")
    from scripts.a5.lettura import projection
    require(role in ("semantic","onboarding"), "Lettore di installazione")
    target = role
    db = batch["receipts"][target]["database"]
    schema, tables = projection(role)
    user = "read_"+role
    password = key(root/user).decode()
    require(db == "new_"+target and target in ("semantic","onboarding","udp","ingestion"), "Banca osservatore")
    sql = rf"""BEGIN;
    SELECT 'CREATE ROLE {user} NOLOGIN NOINHERIT' WHERE NOT EXISTS
      (SELECT FROM pg_roles WHERE rolname='{user}') \gexec
    SELECT format('ALTER ROLE {user} LOGIN PASSWORD %L VALID UNTIL %L',
                  '{password}', now()+interval '30 minutes') \gexec
    ALTER ROLE {user} SET default_transaction_read_only=on;
    GRANT CONNECT ON DATABASE {db} TO {user};
    GRANT USAGE ON SCHEMA {schema} TO {user};
    GRANT SELECT ON {','.join(schema+'.'+t for t in tables)} TO {user};
    COMMIT;"""
    ip = docker("inspect","-f",'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',cid)
    service = root/(role+".conf")
    put(service, (f"[lab_{role}]\nhost={peer['container']}\nhostaddr={ip}\nuser={user}\n"
                  f"dbname={db}\npassword={password}\nsslmode=verify-full\nsslrootcert={root}/new/ca.pem\n").encode())
    previous = os.environ.get("PGSERVICEFILE")
    try:
        run(*instance.local(peer,cid), "-d",db,data=sql.encode())
        os.environ["PGSERVICEFILE"] = str(service)
        yield
    finally:
        if previous is None:
            os.environ.pop("PGSERVICEFILE", None)
        else:
            os.environ["PGSERVICEFILE"] = previous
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
        return step.administrative(action, lab.internal, lab.bearer, lab.send)

    with step.wait_budget(root/"authorization.wait"):
        for _ in range(2*plan["confirmations"]+9):
            iam = lab.iam_state(plan)
            if not iam["bootstrap"]:
                # Administrative GETs open new sessions. Persist the verified
                # closure before issuing any new THS login.
                stamp = contract.digest(plan).encode()
                closed = root/"bootstrap-session.closed"
                if not check:
                    put(root/"bootstrap-scope.removed", stamp)
                    if iam["bootstrapSessionClosed"]:
                        put(closed, stamp)
                if closed.exists():
                    require(not closed.is_symlink() and closed.read_bytes() == stamp, "Ricevuta sessione diversa")
                    iam["bootstrapSessionClosed"] = True
            action = step.advance(plan, snapshot, iam, request,
                                  check=check or initial, prepare_after=prepare_after)
            op = action["action"]
            print("Authorization", op, flush=True)
            if op == "ALIGNED" or initial and op in ("PREPARE", "HUMAN_THS", "CHANGES_REQUESTED", "NEW_PREPARATION_REQUIRED"):
                if initial and not check:
                    lab.close_session()  # The read-back itself used a new THS login.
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


def health(out, name, *, expected_image=None):
    p = load(out/(name+".json"))
    rt = instance.Docker(p)
    doc = rt.inspect(p["container"])
    require(doc["Image"] == (expected_image or p["ci"]["imageId"]) and doc["HostConfig"]["Memory"] == p["resilience"]["memory"]["limitBytes"],
            "Immagine o memoria "+name)
    if not doc["State"]["Running"]:
        raise TimeoutError
    ready = p["readiness"]
    for path in filter(None,(ready["path"], ready.get("functionsPath"))):
        code, raw = rt.probe(doc, path)
        if code not in ready["acceptStatus"] or "jsonStatus" in ready and json.loads(raw)["status"] != ready["jsonStatus"]:
            raise TimeoutError


def check_health(root):
    """Il banco installa i cinque moduli, senza l'avvio systemd del sito A5."""
    from scripts.a5 import salute
    base = root/"new"
    live = base/"servizi/live"
    live.mkdir(parents=True, exist_ok=True)
    put(live/"d213.json", (root/"live/d213.json").read_bytes())
    command = salute.configure(base, code_root(root), dict(disabled="banco senza copie"))
    plan = load(root/"live/mcp.json")
    rt = instance.Docker(plan)
    doc = rt.inspect(plan["container"])
    cid = doc["Id"]
    require(doc["Image"] == plan["ci"]["imageId"] and doc["State"]["Running"] and
            doc["Config"]["Labels"]["ouf.install.plan"] == load(root/"mcp.approval")["stamp"],
            "MCP estraneo")

    def expect_health(code):
        result = subprocess.run([command, "moduli"], capture_output=True, text=True, timeout=75)
        label = "fermo" if code else "sano"
        require(result.returncode == code and "OUF moduli — "+label in result.stdout
                and "Disponibilità mcp — "+label in result.stdout, "ouf-salute "+label)
        print("ouf-salute moduli", label, flush=True)

    expect_health(0)
    rt.stop(cid)
    try:
        expect_health(2)
    finally:
        rt.start(cid)
        until = time.monotonic()+60
        while time.monotonic() < until:
            current = rt.inspect(cid)
            if rt.process(current, gated=True):
                rt.signal(cid)
                break
            time.sleep(.25)
        else:
            raise TimeoutError
    while True:
        try:
            health(root/"live", "mcp")
            break
        except TimeoutError:
            if time.monotonic() >= until:
                raise
            time.sleep(1)
    expect_health(0)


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
    storage = site["access"]["storage"]
    private = storage["renewal"]["network"]
    deposit, = json.loads(docker("network","inspect",private))
    require(deposit["Id"] == storage["networkId"] and deposit["Internal"] and
            {v["Name"] for v in deposit["Containers"].values()} ==
            {root.name, *(root.name+"-"+r for r in sea.g.ROLES)}, "Rete del deposito cambiata")
    for cid, peer in (net["Containers"] | deposit["Containers"]).items():
        networks, mounts = json.loads(docker("inspect","-f",
            '[{{json .NetworkSettings.Networks}},{{json .Mounts}}]',cid))
        who = peer["Name"].removeprefix(root.name+"-")
        expected = {private} if who == root.name else {root.name}
        if who in sea.g.ROLES:
            expected.add(private)
        if who == "gateway":
            expected.add(site["recovery"]["etcd"]["network"])
        if first_features.live_catalog(site):
            from tools.ontopia_egress import private_bridge as net_catalog
            if peer["Name"] == net_catalog.GW:
                from tools.site_profile.catalogues import configuration
                if not net_catalog.inspect(configuration(site),net_catalog.GW):
                    raise TimeoutError
                expected.add(net_catalog.f.NETWORK)
        if set(networks) != expected:
            found.add("Altra rete "+who)
        for m in mounts:
            if m["Type"] == "volume":
                if m.get("Name") != site["postgres"]["volume"]:
                    found.add("Volume estraneo "+who+" "+m["Destination"].replace("/", " "))
            elif Path(m["Source"]).is_relative_to(root/"old"):
                found.add("Accesso origine "+who)
    require(not found, " ".join(sorted(found)))


def verified_authority(root, site, *, initial=False):
    if initial:
        require(not (root/"authority-start.json").exists() and not (root/"rinnova.json").exists()
                and d213.sha((root/"new/ca.pem").read_bytes()) == site["files"]["ca.pem"],
                "Il percorso separato richiede la CA iniziale")
        return site["files"]["ca.pem"]
    from tools.cert_autorenew import manager
    tx = transaction(root, "ca")
    require(tx.get("phase") == manager.DONE and tx.get("result") == "RINNOVATO"
            and tx["old"] == site["files"]["ca.pem"] != tx["new"]
            and tx["new"] == d213.sha((root/"new/ca.pem").read_bytes()), "Passaggio CA non verificato")
    verified_delegates(root, load(root/"new/tls.json"))
    return tx["new"]


def check(root, site, label, ca):
    from tools.site_profile import ontopia_check
    out = root/"live"
    def m8():
        from tools.cert_autorenew.runtime import ready
        table = load(root/"new/tls.json")
        table["inventory"]["caSha256"] = ca
        ready(table, "mcp", 5)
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
        from tools.collaudo import checks as audit, prove_network
        from tools.collaudo.wire import Patience
        from tools.collaudo.readers import Installed
        from tools.collaudo.report import Report, display
        src = Installed(root, bench=True)
        report = Report("configurazione installata")
        with report.reading(2, "Gateway e relay"):
            audit.routes(src, report)
        with report.reading(3, "Gateway verso MCP"):
            prove_network.mcp_transport(src, src.tls_table(), report, Patience())
        audit.databases(src, report)
        with report.reading(6, "deposito"):
            audit.storage(src, report)
        with report.reading(7, "protezioni contenitori"):
            audit.containers(src, report)
        doc = report.result()
        display(doc)
        if doc["codice"] in (2, 3):
            raise ValueError("Configurazione diversa dalla distinta")
        if doc["codice"] == 75:
            raise TimeoutError

    checks.update(lettori=lambda:verify_readers(root, load(out/"d213.json")), configurazione_installata=collaudo, postgres=postgres, seaweedfs=storage, M8_TLS=m8, gateway=lambda:site_access.live(
                      site, root/"new", successor=ca, initial=True),
                  tokens=lambda:refresh(root/"created"), authorization=lambda:permissions(root,site,out,check=True),
                  catalogo=publication, separazione=lambda:separation(root,site,label))
    missing = []
    for name, probe in checks.items():
        try:
            probe()
            print("OK",name)
        except Exception as exc:
            reason("manca "+name+" "+prova_postgres.reason(exc))
            missing.append(exc)
    print("Ricevute Ingestion/UDP verificabili con ontopia_check dopo la prima pratica CSV.")
    if any(isinstance(exc,ValueError) for exc in missing):
        raise ValueError("Verifiche discordanti")
    if missing:
        raise TimeoutError


def catalog_command(root, config, action="verify"):
    from tools.ontopia_egress import live
    require(live.read(live.REQUEST) == config and config["gateway"]["installation"] == root.name,
            "LIVE_CATALOG_CONFIGURATION_INVALID")
    env = dict(os.environ,PYTHONPATH=load(root/"lock.json")["sources"]["gateway"])
    # The ordinary CLI locks against the timer and validates both peers.
    return json.loads(run(sys.executable,"-B","-m","tools.ontopia_egress.live",action,env=env,timeout=100))


@contextmanager
def port_off(root, config):
    from tools.ontopia_egress import live, private_bridge as net
    def ready():
        until = time.monotonic()+120
        while True:
            try:
                require(catalog_command(root,config).get("verified") is True,"LIVE_CATALOG_UNAVAILABLE")
                return
            except TimeoutError:
                if time.monotonic()+5 >= until:
                    raise
                time.sleep(5)

    restored = False
    def resume():
        nonlocal restored
        if not restored:
            require(not net.inspect(config,net.f.APP),"LIVE_CATALOG_CONFIGURATION_INVALID")
            run("systemctl","start",live.TIMER)
            restored = True
            ready()

    ready()
    try:
        run("systemctl","stop",live.TIMER)
        # Wait for the ongoing oneshot to finish before interrupting the port.
        run("systemctl","start",live.UNIT+".service")
        net.stop_port(config)
        require(not net.inspect(config,net.f.APP),"LIVE_CATALOG_CONFIGURATION_INVALID")
        yield resume
    finally:
        if not restored:
            run("systemctl","start",live.TIMER)
            ready()


def stop(root, label):
    if (root/"porta.json").exists():
        from tools.ontopia_egress import live
        from tools.site_profile.catalogues import configuration
        site = load(root/"new/inbox/sito.json")
        require(load(root/"porta.json") == contract.digest(site), "Porta estranea")
        if live.REQUEST.exists():
            catalog_command(root,configuration(site),"remove")
        import prova_catalogo
        prova_catalogo.stop(root)
    draft = root/"draft/d213.json"
    if draft.exists():
        producers = foundation.token_units(load(draft)["access"]["files"])
        for name in sorted(producers, reverse=True):
            if (Path("/run/systemd/system")/name).exists():
                run("systemctl", "stop", name)
    for suffix in ("-etcd.timer", "-etcd.service", ".service"):
        unit = "ouf-"+root.name+"-collector"+suffix
        if (Path("/etc/systemd/system")/unit).exists():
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


def memory_read(folder, assigned):
    # cgroup v2 reports bytes. A reservation, a sample and a high-water mark differ.
    values = {k:int((folder/("memory."+k)).read_text()) for k in ("max","current","peak")}
    require(values["max"] == assigned and 0 < values["current"] <= values["peak"], "Misura memoria")
    return dict(assigned=assigned,current=values["current"],peak=values["peak"])


def measured_memory(root, batch):
    records = {}
    services_to_read = dict(batch["recovery"]["services"])
    if "liveFiles" in batch["ontopia"]:
        from tools.ontopia_egress import private_bridge as net
        services_to_read["catalog-gateway"] = dict(name=net.GW,memoryBytes=net.f.GATEWAY_MIB << 20)
        services_to_read["catalog-egress"] = dict(name=net.f.APP,memoryBytes=net.f.RELAY_MIB << 20)
    for role, spec in services_to_read.items():
        pid = int(docker("inspect","-f","{{.State.Pid}}",spec["name"]))
        if pid <= 0:
            raise TimeoutError
        group, = [line[3:] for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines()
                  if line.startswith("0::/")]
        base = Path("/sys/fs/cgroup")
        folder = (base/group.lstrip("/")).resolve()
        require(folder != base and folder.is_relative_to(base), "Gruppo memoria")
        records[role] = record = memory_read(folder,spec["memoryBytes"])
        require(str(pid) == docker("inspect","-f","{{.State.Pid}}",spec["name"]), "Processo cambiato")
        print("Memoria",role,record["assigned"],record["current"],record["peak"],flush=True)
    require(records, "Misure assenti")
    save(root/"memoria.json",dict(binding=ontopia.hash_json(batch),services=records))


def reference_order(first):
    require(first in ("source","target"), "Ordine dei due CSV")
    return first, "source" if first == "target" else "target"


def reference_target(source, tag):
    from prova_percorso import Sample, LABEL, PUBLIC, PLAN, LABEL_PROPERTY
    # The companion has a material key, never the source's local identifier.
    sample = Sample(single=True, tag=tag)
    sample.header = source.header[1:]
    sample.public_fields = PUBLIC[1:]
    sample.rows = [row[1:] for row in sample.accepted]
    sample.rows[1][0] = source.accepted[1][source.header.index(LABEL)]
    sample.held = 0
    sample.identity = dict(PLAN,key=[LABEL],reason="Identità confermata sull’intera proprietà.",
                           fields={LABEL:dict(target=dict(node="record",role="IDENTITY",direction="FORWARD",
                                                          propertyIri=LABEL_PROPERTY))})
    sample.freeze()
    from prova_percorso import Finder, PRIVATE
    sample.finder = Finder({str(i):row[sample.header.index(PRIVATE)] for i,row in enumerate(sample.rows)})
    return sample


def lab_query(root, module, sql):
    # Only for the disposable installation under the rehearsal lock. Never return cell contents.
    batch = load(root/"live/d213.json")
    peer = batch["instanceReceipt"]
    cid = peer["postgresCid"]
    db = batch["receipts"][module]["database"]
    require(db == "new_"+module and instance.system_id(peer,cid) == peer["system"], "Destinazione osservatore")
    return run(*instance.local(peer,cid),"-d",db,
               data=("BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; "+sql+"; COMMIT;").encode()).strip()


def no_seed(query):
    for module,tables in (("onboarding",("ouf_onboarding.csv_reference_template",
                                         "ouf_onboarding.csv_reference_decision")),
                          ("semantic",("ouf_sem.reference_definition",)),
                          ("udp",("ouf_udp.reference_event","ouf_udp.lot_reference_definition"))):
        statement = "SELECT "+" AND ".join("NOT EXISTS (SELECT FROM "+table+")" for table in tables)
        require(query(module,statement) == "t", "Regole o definizioni già presenti")


def recovery(before, after, *, revoked=False):
    live = {"WAITING","RUNNING"}
    final = {"DONE","BLOCKED"}
    state = after["state"]
    overdue = after["attempts"] >= 128 or after["remaining"] == 0
    require((before["state"] in live and state in live | final
             or before["state"] in final and state == before["state"])
            and (state == "BLOCKED") == (revoked or before["state"] == "BLOCKED")
            and 0 <= before["attempts"] <= after["attempts"]
            and 0 <= after["active"] <= 2 and 0 <= after["remaining"] <= before["remaining"]
            and after["incidents"] in (0,1)
            and (state not in live or not overdue or after["incidents"] == 1)
            and (state != "WAITING" or after["due"] is not None)
            and (state not in final or after["due"] is None),
            "Ripresa dei collegamenti discordante")


def waiting_read(pilot):
    answer = pilot.get(reference_path(pilot))
    require(answer["practiceRef"] == pilot.practice[1] and answer["state"] == "WAITING"
            and answer["items"] == [],"Attesa UDP non osservata")


def saturation(pilot, state):
    from prova_percorso import receipts
    target = pilot.target
    require(pilot.practice[0] != target.practice[0], "Pratiche non indipendenti")
    # Reach the slow lane through real transient failures. No changes to the queue or its clock.
    slow = state(pilot)
    while slow["attempts"] < 4:
        pilot.pause(max(0,slow["due"]-slow["now"])+0.1)
        waiting_read(pilot)
        previous,slow = slow,state(pilot)
        recovery(previous,slow)
        require(slow["attempts"] == previous["attempts"]+1,"Tentativo UDP non osservato")
    waiting_read(target)
    fast = state(target)
    require(fast["state"] == slow["state"] == "WAITING" and fast["dependency"] == slow["dependency"] == "UDP"
            and fast["active"] == 0 and fast["affected"] == 2 and slow["due"] > fast["due"],
            "Attese non distinte")
    # Repeated early reads must not occupy workers or move the retry deadline.
    for _ in range(8):
        waiting_read(pilot)
    receipts(target)
    check = state(pilot)
    recovery(slow,check)
    require(check["attempts"] == slow["attempts"] and check["due"] == slow["due"]
            and check["active"] == 0 and check["now"] < slow["due"],"Attesa non isolata")
    return slow,fast


def gradual_recovery(pilot,state,slow,fast):
    target = pilot.target
    # Poll both as soon as the peer returns. A single simultaneous restart must fail this check.
    waiting_read(pilot)
    no_questions(target)
    first,second = state(target),state(pilot)
    recovery(fast,first)
    recovery(slow,second)
    require(first["state"] == "DONE" and first["now"] >= fast["due"]
            and second["state"] == "WAITING" and second["attempts"] == slow["attempts"]
            and second["now"] < second["due"] == slow["due"] and second["affected"] == 1,
            "Ripresa simultanea o anticipata")
    pilot.pause(second["due"]-second["now"])
    require(questions(pilot)["items"],"Proposta assente alla ripresa")
    last = state(pilot)
    recovery(second,last)
    require(last["state"] == "DONE" and last["now"] >= slow["due"]
            and last["attempts"] > slow["attempts"] and last["active"] == 0,
            "Ripresa incompleta")


RELATED = "urban.object.related_search"


def searches(pair):
    start,kind,end,other,relation = pair
    for direction,key,source,target,expected in (("OUTBOUND",start,kind,other,end),
                                                 ("INBOUND",end,other,kind,start)):
        yield dict(anchorObjectId=key,anchorTypeCode=source,relationIri=relation,direction=direction,
                   targetTypeCodes=[target],limit=10), expected


def hits(result):
    require(not result.get("isError"), "Consultazione dei collegamenti")
    page = result.get("structuredContent") or json.loads(result["content"][0]["text"])
    require(not page.get("partial") and not page.get("truncated") and not page.get("nextCursor")
            and isinstance(page.get("hits"),list), "Consultazione incompleta")
    return page["hits"]


def related_pair(pilot, pair, expected):
    from prova_percorso import uuid
    edges = set()
    for args, target in searches(pair):
        rows = hits(pilot.rpc("tools/call",name=RELATED,arguments=args))
        require([row["urbanObjectId"] for row in rows] == ([target] if expected else []),
                "Destinazione del collegamento discordante")
        edges.update(uuid(row["relationshipId"]) for row in rows)
    require(len(edges) == int(expected), "Relazione discordante nei due versi")


def reference_users(root):
    from tools.collaudo import prove_access
    from tools.collaudo.readers import Installed
    from tools.collaudo.report import Report
    from tools.collaudo.wire import Patience
    return prove_access.Access(Installed(root,bench=True),Report("collegamenti"),Patience()).open()


def doubts_page(users, expected=200):
    session = users.people
    role = users.plan["roles"]["riferimenti"]
    base = session.public
    session.send(session.login(base+"/oauth2/authorization/ouf-ths",
                               base+"/login/oauth2/code/ouf-ths",users.users[role]))
    response = session.send(base+"/trusted-human/reference-doubts/api/page",
                            headers={"Accept":"application/json"},expected=(expected,))
    require(response.status_code == expected, "Autorità sui dubbi discordante")
    return response


@contextmanager
def revoke_during_pause(users):
    doubts_page(users)
    role = users.plan["roles"]["riferimenti"]
    def revoke():
        users.people.revoke_role(users.users[role],role)
        users.people.logout(users.users[role])
    yield revoke
    doubts_page(users,403)


def reference_matrix(access, pair):
    from tools.collaudo.prove_access import refusal
    require(len(access.users) == 9, "Matrice utenti incompleta")
    # The nine temporary users do not own either practice.
    for role in access.users:
        token = access.connector_token(role)
        for args,_ in searches(pair):
            status,result = access.rpc(token,"tools/call",name=RELATED,arguments=args)
            require(status in (403,404) or status == 200 and (
                refusal(result)[0] == 403 or not result.get("isError") and not hits(result)),
                "Relazione riservata accessibile")


def pause_discovery(root,pilot):
    import prova_percorso as csv
    from prova_iam import Lab
    from prova_sentinelle import observe_versions
    def state(owner):
        practice = csv.uuid(owner.practice[1])
        snapshot = lab_query(root,"onboarding",f"""
            SELECT json_build_object('state',w.state,'attempts',w.attempts,
              'now',extract(epoch from clock_timestamp()),'due',extract(epoch from w.due),
              'dependency',w.dependency,
              'affected',(SELECT affected_practices FROM ouf_onboarding.csv_reference_dependency_impact i
                          WHERE i.tenant_id=w.tenant_id AND i.dependency=w.dependency),
              'remaining',greatest(0,86400-extract(epoch from clock_timestamp()-w.began)),
              'incidents',(SELECT count(*) FROM ouf_onboarding.csv_reference_dependency_impact i
                           WHERE i.tenant_id=w.tenant_id AND i.dependency=w.dependency AND i.incident_open),
              'active',(SELECT count(*) FROM ouf_onboarding.csv_reference_work b
                         WHERE b.tenant_id=w.tenant_id AND b.state='RUNNING' AND b.due>clock_timestamp()))
            FROM ouf_onboarding.csv_reference_work w
            WHERE w.practice_id='{practice}' AND w.operation='DISCOVER'
        """)
        return json.loads(snapshot)

    # Stop only the signed lab instance. Do not edit retry clocks, fences or budgets.
    plan = load(root/"created/udp.json")
    doc = instance.Docker(plan).inspect(plan["container"])
    cid = doc["Id"]
    containers = set(docker("ps","-q","--no-trunc").splitlines())
    require(cid in containers and doc["Image"] == plan["ci"]["imageId"]
            and doc["Config"]["Labels"]["ouf.install.plan"] == load(root/"udp.approval")["stamp"],
            "Servizio estraneo")
    with reference_users(root) as users, revoke_during_pause(users) as revoke:
        try:
            docker("stop","--time","15",cid,timeout=30)
            waiting_read(pilot)
            before = state(pilot)
            require(before["state"] == "WAITING" and before["dependency"] == "UDP", "Attesa non persistita")
            csv.restart_service(pilot,root,sys.modules[__name__],"onboarding",containers)
            recovery(before,state(pilot))
            for owner in (pilot,pilot.target):
                owner.ths = Lab(root,owner.ths.site)
                owner.renew = 0
                observe_versions(owner)
            slow,fast = saturation(pilot,state)
            revoke()
        finally:
            docker("start",cid)
            pilot.retry(lambda:health(root/"created","udp"))
    gradual_recovery(pilot,state,slow,fast)
    pilot.mark("saturazione")
    pilot.mark("ripresa_graduale")
    pilot.mark("attesa_chiavi")
    pilot.remember()


RELATION_LABEL = "Cita l’indirizzo dell’altro elenco"


def ordinary_relations(site):
    from prova_percorso import ADDRESS
    terms = site["access"]["csvTerms"]
    namespace = terms["namespace"]
    inverse = "indirizzoCitatoDa"
    for name,label in ((inverse,"Indirizzo citato da"),("citaIndirizzo",RELATION_LABEL)):
        definition = dict(domainRefs=[ADDRESS],rangeRefs=[ADDRESS])
        if name != inverse:
            definition["inverseRef"] = namespace+inverse
        yield dict(semanticId=namespace+name,artifactType="RELATIONSHIP",namespace=namespace,
                   localName=name,ownerRef=terms["owner-ref"],authorityRef=terms["authority-ref"],
                   semanticVersion="1.0.0",labels={"it":label},definition=definition)


def publish_relation(pilot, proposal):
    """Ordinary single-revision MCP proposal, followed by the owner's two THS actions."""
    from prova_percorso import uuid
    iri = proposal["semanticId"]
    error = "Revisione della relazione ordinaria discordante"

    def command(tool, **args):
        require(tool in pilot.tools, "Strumento semantico assente")
        key = pilot.command_id(tool+"/"+iri)
        result = pilot.rpc("tools/call",name=tool,arguments=dict(commandKey=key,**args))
        require(not result.get("isError"),error)
        return result.get("structuredContent") or json.loads(result["content"][0]["text"])

    if iri not in pilot.ordinary_reviews:
        draft = command("semantic.propose",**proposal)
        revision = uuid(draft["revisionId"])
        require(draft["state"] in ("DRAFT","VALIDATED","UNDER_REVIEW"),error)
        version = dict(revisionId=revision,expectedRowVersion=0)
        if draft["state"] == "DRAFT":
            require(draft["rowVersion"] == 0,error)
            draft = command("semantic.review.prepare",**version)
        if draft["state"] == "VALIDATED":
            require(draft["revisionId"] == revision and draft["rowVersion"] == 0,error)
            draft = command("semantic.approval.request",**version,
                            validationRunId=uuid(draft["currentValidationRunId"]))
        require(draft["state"] == "UNDER_REVIEW" and draft["revisionId"] == revision,error)
        challenge = uuid(draft["currentChallenge"]["challengeId"])
        pilot.ordinary_reviews[iri] = dict(revision=revision,challenge=challenge)
        pilot.remember()

    saved = pilot.ordinary_reviews[iri]
    url = "/trusted-human/semantic/api/"+uuid(saved["challenge"])

    def current():
        view = pilot.get(url)
        card = view["card"]
        require(card["challenge_id"] == saved["challenge"] and card["revision_id"] == saved["revision"]
                and not card.get("reviewBatchId") and card["semantic_id"] == iri
                and card["artifact_type"] == "RELATIONSHIP" and card["revision_no"] == 1
                and card["label_json"] == proposal["labels"] and card["definition_json"] == proposal["definition"]
                and card["owner_ref"] == proposal["ownerRef"] and card["authority_ref"] == proposal["authorityRef"]
                and re.fullmatch("[a-f0-9]{64}",card["target_content_hash"])
                and saved.setdefault("hash",card["target_content_hash"]) == card["target_content_hash"],error)
        return view,card

    def act(action,body):
        pilot.remember()
        try:
            pilot.post(url+"/"+action,view,body)
        except (TimeoutError,subprocess.TimeoutExpired):
            pass  # Reconcile a lost answer on the same challenge, never blindly repeat a decision.
        return current()

    view,card = current()
    if card["status"] == "OPEN":
        require("decision" not in saved and not card.get("decision") and card["revision_status"] == "UNDER_REVIEW",error)
        view,card = act("decision",dict(decision="APPROVED",expectedContentHash=saved["hash"]))
    require(card["status"] == card["decision"] == "APPROVED",error)
    decision = uuid(card["approvalDecisionId"])
    require(saved.setdefault("decision",decision) == decision,error)
    if not card.get("publicationSetId"):
        require("publication" not in saved and card["revision_status"] == "UNDER_REVIEW",error)
        view,card = act("publish",dict(approvalDecisionId=decision,contentHash=saved["hash"]))
    publication = uuid(card["publicationSetId"])
    # Later publications may carry this exact revision forward in a new set.
    require(card["revision_status"] == "ACTIVE" and card["approvalDecisionId"] == decision,error)
    saved.setdefault("publication",publication)
    pilot.remember()


def reference_catalog(root,pilot,revision):
    from prova_percorso import hash_ref, uuid, save_private
    # Only the newest admitted, acknowledged set can be used by a subsequent CSV.
    revision = uuid(revision)
    tenant = pilot.tenant.encode("utf-8").hex()
    sql = f"""
        SELECT json_build_array(o.publication_set_id,o.catalog_hash)
        FROM ouf_sem.row_model_catalog_outbox o
        JOIN ouf_sem.row_model_live_catalog l USING (tenant_id,epoch,publication_set_id)
        JOIN ouf_sem.semantic_publication_member m USING (publication_set_id)
        WHERE m.revision_id='{revision}' AND o.state='ACKED'
          AND o.tenant_id=convert_from(decode('{tenant}','hex'),'UTF8')
          AND o.publication_set_id=(SELECT publication_set_id FROM ouf_sem.semantic_publication_set
                                   WHERE status='PUBLISHED' ORDER BY publication_no DESC LIMIT 1)
          AND o.epoch=(SELECT max(epoch) FROM ouf_sem.row_model_catalog_outbox WHERE tenant_id=o.tenant_id)
    """
    while not (row := lab_query(root,"semantic",sql)):
        pilot.pause(5)
    publication,digest = json.loads(row)
    pin = dict(publicationSetId=uuid(publication),catalogHash=hash_ref(digest))
    save_private(root/"catalogo-collegamenti.json",dict(binding=ontopia.hash_json(pilot.batch),pin=pin))
    pilot.catalog = dict(pilot.catalog,**pin)


def companion(root, site, pilot):
    import prova_percorso as csv
    first,_ = reference_order(os.environ.get("OUF_REFERENCE_ORDER","source"))
    marker = root/"inizio-collegamenti.json"
    relations = list(ordinary_relations(site))
    initial = dict(binding=ontopia.hash_json(pilot.batch),first=first,relations=ontopia.hash_json(relations))
    if not marker.exists():
        no_seed(lambda module,sql:lab_query(root,module,sql))
        require(lab_query(root,"semantic","""SELECT NOT EXISTS (SELECT FROM ouf_sem.semantic_artifact
                    WHERE local_name IN ('indirizzoCitatoDa','citaIndirizzo'))""") == "t",
                "Relazione ordinaria già presente")
        save(marker,initial)
    require(load(marker) == initial, "Ordine o installazione cambiati")
    pilot.discover()
    if not hasattr(pilot,"ordinary_reviews"):
        pilot.ordinary_reviews = {}
    for proposal in relations:
        publish_relation(pilot,proposal)
    if not pilot.rule_command:
        reference_catalog(root,pilot,pilot.ordinary_reviews[relations[-1]["semanticId"]]["revision"])
    pilot.mark("catalogo_relazioni")
    pilot.remember()
    target = csv.Pilot(root,site,refresh,deadline=pilot.end,
                       sample=reference_target(pilot.sample,csv.sample_tag(root,"destinazione")))
    from prova_sentinelle import observe_versions
    target.private_markers = observe_versions(target)
    target.resume(root,"destinazione")
    if first == "target":
        publish_target(target)
    return target


def publish_target(target):
    import prova_percorso as csv
    if not target.finished:
        target.discover()
        if not target.receipt:
            target.follow()
        csv.receipts(target)
        no_questions(target)
        target.mark("senza_regole")
        target.finished = True
        target.remember()


def confirm_reference(pilot,view):
    from prova_percorso import LABEL
    ordinal = pilot.sample.header.index(LABEL)
    examples = [dict(row=n,values=[r[ordinal]],citations=[dict(parts=[r[ordinal]],effect="LOOKUP")])
                for n,r in enumerate(pilot.sample.accepted[:20])]
    settings = dict(profileId="p1",separator=None,placeholders=[],visibility="RESTRICTED",precisionConfirmed=False)
    first_question(pilot,view,ordinal,examples,settings,label=RELATION_LABEL)


def installed_definition(root, expected):
    from prova_percorso import hash_ref, positive, uuid
    require(len(expected) == 3 and uuid(expected[0]) and positive(expected[1]) and hash_ref(expected[2]),
            "Revisione della regola non valida")
    # The isolated run began without any 3f definition. A second draft is also a failure.
    observed = lab_query(root,"semantic","""
        SELECT coalesce(json_agg(CASE WHEN r.lifecycle_status='ACTIVE' AND h.revision_id IS NOT NULL
            THEN json_build_array(r.artifact_id,r.revision_no,d.definition_hash) END),'[]'::json)
        FROM ouf_sem.reference_definition d
        JOIN ouf_sem.artifact_revision r ON r.revision_id=d.revision_id
        LEFT JOIN ouf_sem.artifact_active_revision h ON h.revision_id=r.revision_id
    """)
    require(json.loads(observed) == [expected], "Definizione assente, duplicata o diversa dalla consegna")


def installed_pair(root, site, pilot):
    import html
    from tools.collaudo.prove_access import refusal
    from prova_percorso import REVIEW, _json, uuid
    target = pilot.target
    publish_target(target)
    require(pilot.practice[0] != target.practice[0] and pilot.asset != target.asset, "Elenchi non distinti")
    if pilot.pair and "matrice" in pilot.observed:
        # The next publication may already have removed the edge during an interrupted run.
        return
    if not pilot.rule_receipt and not pilot.rule_command and "attesa_chiavi" not in pilot.observed:
        pause_discovery(root,pilot)
    page = pilot.get(REVIEW+"references/",page=True)
    meta = re.findall(r'<meta name="reference-review" content="([^"]+)">',page)
    require(len(meta) == 1, "Pagina dei collegamenti assente")
    view = _json(html.unescape(meta[0]).encode(),"reference-review")
    require({pilot.practice[1],target.practice[1]} <= {l["practiceRef"] for l in view["lists"]},
            "Manca una pratica pubblicata")
    if not pilot.rule_receipt:
        confirm_reference(pilot,view)
    delivered(pilot,pilot.rule_receipt)
    pilot.mark("consegna")
    # Read only stable identifiers of the single shared synthetic citation.
    # No key or original value leaves PostgreSQL. MCP is the actual graph assertion.
    rule = uuid(pilot.rule_receipt["ruleId"])
    decision = uuid(pilot.rule_receipt["decisionRef"])
    approved_key = lab_query(root,"onboarding",f"""
        SELECT template_hash FROM ouf_onboarding.csv_reference_decision
        WHERE decision_ref='{decision}' AND rule_id='{rule}' AND choice='CONFIRM' AND version=1
    """)
    from prova_percorso import hash_ref
    hash_ref(approved_key)
    query = f"""
        SELECT json_build_array(a.origin,x.canonical_type,b.origin,y.canonical_type,h.definition->>'iri',
                                h.payload#>>'{{binding,spec,direction}}',h.source_id,t.source_id,
                                h.payload#>>'{{binding,spec,definitionId}}',
                                h.payload#>'{{binding,spec,definitionVersion}}',
                                h.payload#>>'{{binding,spec,definitionHash}}',p.key_id,h.payload->>'decisionRef',
                                h.payload->'binding' ? 'keyId' or h.payload ? 'keyId')
        FROM ouf_udp.reference_head h JOIN ouf_udp.reference_plan p USING(event_id)
        JOIN ouf_udp.reference_key_publication s ON s.source_id=h.source_id AND s.tenant_id=h.tenant_id
        JOIN ouf_udp.reference_key_publication t ON t.source_id=h.payload#>>'{{binding,spec,target,sourceId}}'
                                                AND t.tenant_id=h.tenant_id
        JOIN ouf_udp.lot_reference_posting a ON a.visible_hash=s.visible_hash AND NOT a.offered
        JOIN ouf_udp.lot_reference_posting b ON b.visible_hash=t.visible_hash AND b.offered
             AND (a.key_hash,a.canonical)=(b.key_hash,b.canonical)
        JOIN ouf_udp.lot_visible_object x ON x.visible_hash=a.visible_hash AND x.urban_object_id=a.origin
        JOIN ouf_udp.lot_visible_object y ON y.visible_hash=b.visible_hash AND y.urban_object_id=b.origin
        WHERE h.rule_id='{rule}' AND h.version=1 AND h.payload->>'action'='INSTALL'
    """
    while True:
        observation = lab_query(root,"udp",query)
        if observation:
            break
        pilot.pause(5)
    row = json.loads(observation)
    require(row[11:] == [approved_key,decision,False],"Chiave della consegna discordante")
    installed_definition(root,row[8:11])
    revision = lab_query(root,"semantic",f"""
        SELECT d.revision_id FROM ouf_sem.reference_definition d
        JOIN ouf_sem.artifact_revision r USING(revision_id) WHERE r.artifact_id='{uuid(row[8])}'
    """)
    reference_catalog(root,pilot,revision)
    require(row[6:8] == [pilot.practice[0],target.practice[0]] and row[5] == "OUTBOUND"
            and row[4] == list(ordinary_relations(site))[-1]["semanticId"],
            "Consegna ad altri elenchi")
    pair = row[:5]
    related_pair(pilot,pair,True)
    pilot.pair = pair
    pilot.mark("andata")
    pilot.mark("ritorno")
    with reference_users(root) as users:
        reference_matrix(users,pair)
        doubt_denial(users,pilot)
        role = users.plan["roles"]["titolare"]
        users.people.revoke_role(users.users[role],role)
        token = users.connector_token(role)
        for args,_ in searches(pair):
            status,result = users.rpc(token,"tools/call",name=RELATED,arguments=args)
            require(status in (403,404) or status == 200 and refusal(result)[0] == 403,
                    "Consultazione dopo revoca")
        related_pair(pilot,pair,True)
        pilot.mark("revoche")
    pilot.mark("matrice")
    pilot.remember()


def recompose(root,site,pilot,update):
    import prova_percorso as csv
    delivered(update,pilot.rule_receipt)
    related_pair(update,pilot.pair,False)
    pilot.mark("rottura")
    # Same stable source and role. Restore only the changed citation.
    sample = update.sample.successor()
    sample.rows[1][1] = pilot.sample.rows[1][1]
    sample.header[-1] = pilot.sample.header[-1]
    sample.freeze()
    restored = csv.Pilot(root,site,refresh,sample=sample,deadline=pilot.end)
    restored.predecessor = update
    restored.references = sys.modules[__name__]
    restored.exercise_references = True
    from prova_sentinelle import observe_versions
    observe_versions(restored)
    restored.resume(root,"ricomposizione")
    restored.discover()
    if not restored.receipt:
        restored.follow()
    csv.receipts(restored)
    delivered(restored,pilot.rule_receipt)
    related_pair(restored,pilot.pair,True)
    pilot.mark("ricomposizione")
    pilot.remember()


def doubt_command(page, rule):
    from uuid import uuid4
    from prova_percorso import uuid, positive, hash_ref
    candidates = [g for g in page["items"] if g["ruleId"] == rule]
    require(len(candidates) == 1, "Dubbio non univoco")
    group, = candidates
    require(group["reason"] in ("MULTIPLE","TYPE","CONTRADICTED") and group["complete"] is True
            and positive(group["version"]), "Gruppo non decidibile")
    return dict(contract="ReferenceDecisionV1",commandKey=str(uuid4()),listId=uuid(page["listId"]),
                page=page["page"],groupId=uuid(group["groupId"]),expectedVersion=group["version"],
                groupHash=hash_ref(group["groupHash"]),choice="REJECT",optionId=None,reason="NO_VALID_TARGET")


def doubt_result(command,group,status,body,*,authorized):
    from prova_percorso import uuid, fields
    if not authorized:
        require(status == 403 and body.get("code") == "REFERENCE_AUTHORITY", "Dubbio senza autorità")
        return
    fields(body,"commandKey groupId version decisionRef state affected")
    require(status == 200 and body["state"] == "DECIDED" and uuid(body["decisionRef"])
            and body["commandKey"] == command["commandKey"] and body["groupId"] == command["groupId"]
            and body["version"] == command["expectedVersion"]+1 and body["affected"] == group["rows"],
            "Decisione fuori dal gruppo autorizzato")


def doubt_denial(users,pilot):
    # A transport scope is not a group grant. Never write an installation-wide override.
    session = users.people
    base = session.public
    path = base+"/trusted-human/reference-doubts/api/"
    response = doubts_page(users)
    page = response.json()
    rule = pilot.rule_receipt["ruleId"]
    if not any(group["ruleId"] == rule for group in page["items"]):
        return
    command = doubt_command(page,rule)
    group, = [g for g in page["items"] if g["groupId"] == command["groupId"]]
    headers = {"Origin":base,response.headers["X-CSRF-Header"]:response.headers["X-CSRF-Token"]}
    reply = session.send(path+"decide","POST",headers=headers,json=command,expected=(403,))
    doubt_result(command,group,reply.status_code,reply.json(),authorized=False)
    pilot.mark("diniego_dubbio")


def reference_path(pilot):
    from prova_percorso import REVIEW, uuid
    return REVIEW+"api/"+uuid(pilot.practice[1])+"/references"


def reference_ordinals(values):
    require(type(values) is list and 1 <= len(values) <= 16
            and all(type(n) is int and 0 <= n <= 511 for n in values)
            and len(set(values)) == len(values),"REFERENCE_COMPONENT_INVALID")
    return values


def validate_question(item):
    from prova_percorso import fields, uuid
    fields(item, "ruleId ordinal ordinals state question options nextCursor")
    require(uuid(item["ruleId"]) and type(item["ordinal"]) is int
            and item["ordinal"] == reference_ordinals(item["ordinals"])[0]
            and 0 < len(item["question"]) <= 512 and item["nextCursor"] is None
            and 1 <= len(item["options"]) <= 25,"REFERENCE_PREVIEW_CHANGED")
    seen = set()
    for option in item["options"]:
        fields(option,"optionId label direction ordinals profiles requiresPublication precise")
        reference_ordinals(option["ordinals"])
        require(uuid(option["optionId"]) not in seen and option["direction"] in ("OUTBOUND","INBOUND"),
                "REFERENCE_PREVIEW_CHANGED")
        seen.add(option["optionId"])


def questions(pilot):
    from prova_percorso import fields, positive, hash_ref
    while True:
        page = pilot.get(reference_path(pilot))
        fields(page, "contract practiceRef revision expectedVersion configurationHash state items nextCursor")
        pilot.sample.private(json.dumps(page,ensure_ascii=False))
        require(page["contract"] == "ReferenceQuestionsV1" and page["practiceRef"] == pilot.practice[1]
                and positive(page["expectedVersion"]) and positive(page["revision"])
                and page["revision"] <= 2147483647 and hash_ref(page["configurationHash"])
                and page["nextCursor"] is None and isinstance(page["items"],list) and len(page["items"]) <= 25,
                "REFERENCE_PREVIEW_CHANGED")
        if page["state"] == "WAITING":
            require(not page["items"], "REFERENCE_PREVIEW_CHANGED")
            pilot.pause(5)
            continue
        require(page["state"] == "READY", "REFERENCE_PREVIEW_CHANGED")
        for item in page["items"]:
            validate_question(item)
        return page


def no_questions(pilot):
    require(not questions(pilot)["items"], "Proposta senza secondo elenco")


def delivered(pilot, receipt):
    # Reopen the current projection. APPROVED alone says nothing about UDP.
    while True:
        items = questions(pilot)["items"]
        matches = [item for item in items if item["ruleId"] == receipt["ruleId"]]
        require(len(matches) == 1, "REFERENCE_PREVIEW_CHANGED")
        state = matches[0]["state"]
        if state == "DELIVERED":
            return
        require(state in ("APPROVED","DELIVERY_PENDING","WAITING"), "REFERENCE_PREVIEW_CHANGED")
        pilot.pause(5)


def first_question(pilot, view, ordinal, examples, settings, *, label=None):
    from prova_percorso import fields, positive, uuid, hash_ref, fresh
    path = reference_path(pilot)
    changed = "REFERENCE_PREVIEW_CHANGED"
    page = questions(pilot)
    card = view.get("card")
    if card:
        require(page["configurationHash"] == hash_ref(card["configuration_hash"])
                and page["expectedVersion"] == card["lockVersion"]
                and page["revision"] == card["rowModel"]["revision"], changed)
    # The question describes the first option. Only the chosen option binds the key in order.
    selected = [(item,option) for item in page["items"] for option in item["options"]
                if option["direction"] == "OUTBOUND" and option["ordinals"] == [ordinal]
                and not option["label"].startswith("Questa colonna rimanda a un altro elenco · ")
                and (label is None or option["label"].startswith(label+" · "))]
    require(len(selected) == 1, "Prima proposta assente o ambigua")
    (item,option), = selected
    rule = uuid(item["ruleId"])
    current = dict(expectedVersion=page["expectedVersion"],revision=page["revision"],ruleId=rule)
    selector = dict(current,optionId=uuid(option["optionId"]))
    if not pilot.rule_command:
        require(item["state"] in ("PROPOSED","PREPARING_DEFINITION","WAITING_APPROVAL","PREVIEWED")
                and option["requiresPublication"] is True and option["precise"] is False
                and option["profiles"] == [settings["profileId"]], changed)
        pilot.mark("proposta")
        prepared = pilot.post(path+"/prepare",view,dict(contract="ReferencePrepareV1",
                              commandKey=pilot.command_id("prepare/"+rule),**selector))
        pilot.sample.private(json.dumps(prepared,ensure_ascii=False))
        fields(prepared,"contract ruleId optionId state reviewBatchId reviewHash expiresAt")
        require(prepared["contract"] == "ReferencePreparationV1" and prepared["state"] == "READY"
                and prepared["ruleId"] == rule and prepared["optionId"] == selector["optionId"]
                and uuid(prepared["reviewBatchId"]) and re.fullmatch("[a-f0-9]{64}",prepared["reviewHash"])
                and fresh(prepared["expiresAt"]), changed)
        fields(settings,"profileId separator placeholders visibility precisionConfirmed")
        preview = pilot.post(path+"/preview",view,dict(contract="ReferenceLocalPreviewV1",**selector,**settings))
        fields(preview,"contract ruleId optionId expectedVersion revision examples publication previewHash expiresAt")
        publication = preview["publication"]
        pilot.sample.private(json.dumps(publication,ensure_ascii=False))
        require(preview["contract"] == "ReferenceLocalPreviewResultV1"
                and all(preview[k] == v for k,v in selector.items()) and fresh(preview["expiresAt"])
                and isinstance(publication,dict) and all(publication[k] == prepared[k] for k in ("reviewBatchId","reviewHash"))
                and 1 <= len(examples) <= 20 and preview["examples"] == examples, changed)
        fields(publication,"reviewBatchId reviewHash label description")
        require(label is None or publication["label"] == label,changed)
        pilot.mark("anteprima_regola")
        pilot.rule_command = dict(commandKey=pilot.command_id("rule/"+rule),**current,
                                  previewHash=hash_ref(preview["previewHash"]),decision="CONFIRM")
        pilot.remember()
    require(all(pilot.rule_command[k] == v for k,v in current.items()), changed)
    receipt = pilot.post(path+"/decide",view,pilot.rule_command)
    pilot.sample.private(json.dumps(receipt,ensure_ascii=False))
    fields(receipt,"ruleId version decisionRef state")
    require(receipt["ruleId"] == rule and positive(receipt["version"])
            and uuid(receipt["decisionRef"]) and receipt["state"] == "APPROVED", changed)
    pilot.rule_receipt = receipt
    pilot.mark("conferma_regola")
    pilot.remember()
    return receipt


def qualify(observed):
    required = {
        "THS": "nuovo aggiorna rinomina differenze pubblicazione ripubblicazione",
        "GATEWAY": "indirizzo continuita inesistente escluso ritirato",
        "MCP": "locale porta_spenta riavvio_porta esterna attesa ripresa_catalogo riapertura",
        "A5": "memoria memoria_porta ritiro sentinelle revoche",
    }
    if first_features.discovery_v2(True):
        required["THS"] += " alternativa_visibile decisione_esterna due_finestre adozione offerta_verificata pagina_attiva"
        required["MCP"] += " generica senza_proprieta lessico"
        required["A5"] += " recinto_catalogo personale riservata specifica"
    if first_features.enabled("references"):
        required["THS"] += " catalogo_relazioni senza_regole proposta anteprima_regola conferma_regola consegna riuso_regola diniego_dubbio dubbio"
        if os.environ.get("OUF_REFERENCE_ORDER","source") == "source":
            required["THS"] += " attesa_chiavi saturazione ripresa_graduale"
        required["MCP"] += " andata ritorno rottura ricomposizione matrice"
    missing = False
    for where, checks in required.items():
        for check in checks.split():
            present = check in observed
            missing |= not present
            print("D245",check,where,"OK" if present else "NON_VERIFICATO",flush=True)
    require(not missing,"Prova funzionale incompleta")


def main():
    if sys.argv[1:] == ["--modello"]:
        print(json.dumps(template(),indent=2))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=STEPS)
    parser.add_argument("--name", required=True)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--initial-ca", action="store_true")
    parser.add_argument("--prepare-after", help="ID della scheda conclusa da sostituire")
    args = parser.parse_args()
    require(not args.initial_ca or args.step in ("controlla", "percorso", "sentinelle", "estensioni"), "Fase con CA iniziale")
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
        labels = json.loads(docker("info","-f","{{json .Labels}}")) or []
        require("ouf.rehearsal="+args.name in labels,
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
                catalog_binding(root)
            return
        hostnames(root,site)
        if (root/"created").is_dir():
            for role in ("onboarding","semantic","udp","ingestion","csv"):
                if role in ("onboarding","semantic") or (root/("read_"+role)).exists():
                    revoke(root/"created",role)
        if args.step == "accendi":
            service = Laboratory(root, site, cfg, label)
            infrastructure(root)
            with phase(5):
                timers = services.materials(service.h)
            with phase(11):
                service.gateway()
            out = databases(root,cfg)
            service.postgres(load(out/"d213.json")["instanceReceipt"]["postgresCid"])
            with phase(4):
                from prova_iam import Lab
                service.iam(None)
                Lab(root, site).iam_state(load(out/"authorization.json"))
                refresh(out)
                for timer in timers:
                    services.start_timer(timer)
            with phase(11):
                service.apisix(False, None)
                service.control(None)
            with phase(10):
                install(root,out,"onboarding")
            with phase(11):
                publish(root, site, out, "AVVIO")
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
                service = Laboratory(root, site, cfg, label)
                service.m8(None)
                service.readers()
            with phase(17):
                final = live(root,cfg,out)
            with phase(16):
                refresh(final)
                install(root,final,"mcp")
                endpoints.ready(lambda: service.m8(None, operational=True))
                publish(root, site, final, "APERTO")
            # All client namespaces now exist. Run the same control as the boot timer.
            control = subprocess.run([root/"ouf-certificati", "controlla"], timeout=600, capture_output=True)
            for name, row in load(root/"new/tls.json")["rows"].items():
                if row["adapter"] == "internal":
                    tls_reason(transaction(root, name))
            diagnostics.check_child(control, pending=True)
            check_health(root)
            if first_features.live_catalog(site):
                from tools.ontopia_egress import live as catalog_owner
                if not (root/"porta.json").exists():
                    require(not any(os.path.lexists(path) for path in
                                    (catalog_owner.ROOT,catalog_owner.REQUEST.parent,
                                     *catalog_owner.units(Path(cfg["sources"]["gateway"])))),
                            "Porta estranea")
                    save(root/"porta.json",contract.digest(site))
                require(load(root/"porta.json") == contract.digest(site),"Porta cambiata")
                import prova_catalogo
                from tools.site_profile.catalogues import configuration
                prova_catalogo.prepare(root,args.name,labels,configuration(site)["fence"])
                services.catalog_timer(service.h)

        elif args.step == "rinnova":
            if not (root/"authority-start.json").exists():
                rotate(root)
            rotate_authority(root)
            from tools.site_profile import keycloak
            batch = load(root/"live/d213.json")
            refresh(root/"live")
            keycloak.verify(site, batch["instanceReceipt"])
            verify_readers(root, batch)
        elif args.step == "controlla":
            check(root, site, label, verified_authority(root, site, initial=args.initial_ca))
        elif args.step == "estensioni":
            import prova_percorso
            verified_authority(root, site, initial=args.initial_ca)
            prova_percorso.extended(root, site, sys.modules[__name__])
        elif args.step == "sentinelle":
            import prova_sentinelle
            verified_authority(root, site, initial=args.initial_ca)
            prova_sentinelle.run(root, site, sys.modules[__name__])
            if first_features.live_catalog(site):
                batch = load(root/"live/d213.json")
                require("liveFiles" in batch["ontopia"],"LIVE_CATALOG_CONFIGURATION_INVALID")
                import prova_catalogo
                from tools.site_profile.catalogues import configuration
                prova_catalogo.check(root,configuration(site)["fence"])
                measured_memory(root,batch)
                proof = load(root/"funzioni.json")
                require(proof["binding"] == ontopia.hash_json(batch), "Distinta cambiata")
                qualify(set(proof["checks"]) | {"memoria","memoria_porta","sentinelle","ritiro"})
        elif args.step == "percorso":
            import prova_percorso
            verified_authority(root, site, initial=args.initial_ca)
            from tools.collaudo import checks as audit
            from tools.collaudo.report import Report, display
            report = Report("percorso")
            from prova_iam import Lab
            from tools.collaudo.readers import Installed
            from tools.collaudo.rotation import rotation
            from tools.collaudo.wire import Patience
            if first_features.live_catalog(site):
                if not (root/"seme.json").exists():
                    save(root/"seme.json",secrets.token_hex(16))
                seed = load(root/"seme.json")
                require(re.fullmatch("[0-9a-f]{32}",seed), "Seme non valido")
                print("Seme",seed,flush=True)
            with rotation(Installed(root, bench=True), Lab(root, site), Patience()):
                audit.human(report, prova_percorso.run(root, site, refresh, phase,
                            lab=sys.modules[__name__] if first_features.live_catalog(site) else None))
            doc = report.result()
            display(doc)
            require(doc["codice"] == 0, "Verificare il percorso umano")
            print("Fine", contract.digest(load(root/"live/d213.json")), report.pins["lotto"], flush=True)


def reason(text):
    print("Motivo",re.sub(r"[^A-Za-z0-9 ._—àèéìòù'-]"," ",re.sub(r"[0-9A-Za-z+/=_-]{24,}",
          lambda m: m[0] if re.fullmatch("[A-Za-z_]+|HTTP_[0-9]{3}_[A-Z_]+",m[0]) else "[omesso]",text))[:200],flush=True)


def position(exc):
    """Where it stopped: our own frames and a reason without values."""
    if refusal := diagnostics.module_http(exc):
        print("Motivo", refusal, flush=True)
        return
    if isinstance(exc, artifacts.shared_contracts.ContractError):
        for line in str(exc).splitlines():
            print("Motivo", line, flush=True)
        return
    import traceback
    frames = traceback.extract_tb(exc.__traceback__)
    if sys.argv[1:2] in (["percorso"], ["sentinelle"], ["estensioni"]):
        for frame in reversed(frames):
            name = Path(frame.filename).name
            if name in ("prova_generale.py","prova_percorso.py","prova_sentinelle.py","prova_catalogo.py","public_objects.py"):
                if frame.name == "qualify":
                    return
                code = "SERVICE_UNAVAILABLE" if isinstance(exc,(OSError,subprocess.TimeoutExpired)) else "NON_VERIFICATO"
                if isinstance(exc,ValueError) and str(exc) in {
                    "CSV_REF","CSV_RENAME","CSV_BASE_CHANGED","CSV_DRIFT","CSV_EXPIRED","CSV_AUTHORITY",
                    "THS_REVIEW_STALE_CARD","OPEN_DATA_DRAFT_CHANGED","REFERENCE_PREVIEW_CHANGED","REFERENCE_AUTHORITY",
                    "REFERENCE_PREVIEW_EXPIRED","REFERENCE_COMPONENT_INVALID"}:
                    code = str(exc)
                print("Motivo","Attesa" if code == "SERVICE_UNAVAILABLE" else "Verificare",
                      sys.argv[1],frame.name,name,frame.lineno,code,flush=True)
                return
    for frame in frames:
        path = Path(frame.filename)
        if path.is_relative_to(Path(__file__).resolve().parents[2]):
            print("Posizione",path.name,frame.lineno,type(exc).__name__,flush=True)
    if isinstance(exc, diagnostics.ChildStop) and hasattr(exc, "refused"):
        print("Motivo Punto", exc.refused, flush=True)
    message = prova_postgres.reason(exc)
    if prova_postgres.valid(message) or diagnostics.public(message):
        print("Motivo", message, flush=True)
        return
    if sys.argv[1:2] in (["percorso"],["sentinelle"],["estensioni"]):
        reason("Verificare il percorso funzionale")
        return
    reason(message)


if __name__ == "__main__":
    started = time.monotonic()
    try:
        main()
    except (OSError,subprocess.TimeoutExpired,generation.Retry,contract.Held) as exc:
        position(exc)
        # Exact codes and exception names only: say which wait this is.
        if len(exc.args) == 1 and diagnostics.code(exc.args[0]):
            print("Motivo Attesa", diagnostics.code(exc.args[0]), flush=True)
        if isinstance(exc,contract.Held) and not generation.transient(exc):
            sys.exit(2)
        print("Attesa, ripetere lo stesso passo",type(exc).__name__)
        sys.exit(75)
    except Exception as exc:
        position(exc)
        sys.exit(2)
    finally:
        if sys.argv[1:2] and sys.argv[1] in STEPS:
            print(sys.argv[1], round(time.monotonic()-started,1), "s", file=sys.stderr)
