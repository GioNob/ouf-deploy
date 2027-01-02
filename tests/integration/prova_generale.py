"""D-213 rehearsal on a dedicated, offline Linux Docker Engine (never Desktop's shared daemon)."""
import argparse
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
import traceback
from types import SimpleNamespace
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(HERE)]
import prova_a2
from tools.module_release import contract, generation, instance, supervised_gate
from tools.row_model_profiles import H, load, require
from tools.site_profile import access, d213, ontopia
from tools.site_profile import foundation
from tools.site_profile.foundation import (certificate_inputs, delegates, expect, key,
                                           put, refresh, tls_units)
from scripts.a5 import machine, endpoints, evidence, services, lettura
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
                recovery=services.recovery.DEFAULTS.copy(),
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


def machine_receipt(root, site):
    """Same fields the boot reads from the receipt of scripts/a5/machine.py."""
    return dict(generation=root.name, root=str(root/"new"), files={k:site["files"][k] for k in ("ca.pem", "truststore")})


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
    save(base/"machine.json", machine_receipt(root, site))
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


def memory_profile(modules, available, live):
    """Use the declared bench minima only if the host cannot fit the site."""
    from tools.site_profile import minima
    limits = services.recovery.DEFAULTS.copy()
    required = minima.minimum_mib(caddy=False, live=live)
    if available < required:
        required -= limits["reserveMiB"]-minima.BENCH_RESERVE
        limits["reserveMiB"] = minima.BENCH_RESERVE
    if live and available < required:
        modules = {name:dict(row,memoryMiB=minima.BENCH.get(name,row["memoryMiB"]))
                   for name,row in modules.items()}
    return modules, limits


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
    from tools.site_profile import postgres
    modules, recovery = memory_profile(cfg["modules"],postgres.resources()[0],bool(cfg.get("meaningVerification")))
    recovery["etcd"] = dict(name=prefix+"-etcd", port=2379, network=aux, memoryMiB=256)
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
    if cfg.get("meaningVerification"):
        settings["liveCatalog"] = catalog_parameters()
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
    """Verify the sealed inputs without computing a second OntoPiA reference."""
    from tools.ontopia_egress import projection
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
    require(delivery["phase"] == "BASE" and contract.matches(contract.SHA,delivery["frame"])
            and ontopia.file_hash(draft/"semantic.properties") == delivery["propertiesSha256"],
            "Riferimento OntoPiA diverso")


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
    # A5 keeps here the table it installed. The final batch renders it again and its pin differs.
    put(root/"new/journal/servizi.json", machine.seed.canonical(dict(done=dict(certificati=d213.sha(tls)))))
    put(root/"clock.py", (HERE/"prova_orologio_tls.py").read_bytes())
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
            require(data.count(b"OnBootSec=1min") == 1, "Avvio timer TLS")
            data = data.replace(b"OnBootSec=1min", b"OnActiveSec=1s\nOnUnitInactiveSec=15s")
        elif name in ("ouf-certificati.service", "ouf-certificati-storage.service", "ouf-r3-cert-renewal.service"):
            # Only the disposable lab substitutes a clock. Keep the generated entry points.
            prefix = b"ExecStart=/usr/bin/python3 -I -B "
            require(data.count(prefix) == 1, "Comando timer")
            data = data.replace(prefix, prefix+os.fsencode(root/"clock.py")+b" ")
        put(Path("/run/systemd/system")/name, data, mode=0o644)
    run("systemctl", "daemon-reload")


def tls_journal(root):
    path = Path("/var/lib")/("ouf-"+root.name+"-tls")/"giornale.json"
    return json.loads(path.read_bytes()) if path.exists() else {"items": {}}


def transaction(root, role):
    return tls_journal(root)["items"].get(role, {})


def tls_code(value):
    from tools.cert_autorenew import flow
    from tools.site_profile.expiry import IMPACT
    parts = str(value).split(".")
    if (len(parts) == 3 and set(parts[:2]) <= {*IMPACT, "root"}
            and parts[2] in flow.TRANSIENT | flow.PERMANENT):
        return value
    if value in ("Attesa sincronizzazione orologio", "MissingAck", "NegativeAck", "TimeoutError",
                 "ValueError", "OSError", "CalledProcessError", "TimeoutExpired", "PermissionError",
                 "FileNotFoundError", "Held", "BlockingIOError"):
        return value
    return "non riconosciuto" if value else "assente"


def tls_reason(tx):
    for detail in [*tx.get("waiting", {}).values(), tx]:
        if detail.get("reason"):
            reason("TLS " + ("bloccato " if detail.get("blocked") else "riprovo ") + tls_code(detail["reason"]))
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


TLS_STALL = 60


def authority_progress(name, tx):
    from tools.cert_autorenew import manager, model
    from tools.cert_autorenew.common import valid_code
    from tools.site_profile.expiry import IMPACT
    phases = (*model.CA, *model.ROLLBACK, model.REPLACE, manager.OK, manager.DONE, manager.WAIT)
    def field(key, allowed):
        value = tx.get(key)
        return value if value in allowed else "assente" if value is None else "non riconosciuto"
    phase = field("phase", phases)
    ca_phase = field("caPhase", phases)
    result = field("result", ("OK", "RINNOVATO", "RITORNO"))
    print("TLS fase", name, phase, "caPhase", ca_phase, "esito", result, flush=True)
    if tx.get("resume"):
        print("Motivo TLS", name, "ripresa", field("resume", phases), flush=True)
    if name != "ca" and phase == manager.DONE and ca_phase == "assente":
        print("Motivo TLS", name, "ricevuta senza cambio di autorità", flush=True)
    if name == "ca" and phase == manager.OK:
        print("Motivo TLS ca", "rinnovo in attesa" if tx.get("due") else "rinnovo non dovuto", flush=True)
    waiting = {}
    for role, detail in sorted(tx.get("waiting", {}).items()):
        label = role if role in IMPACT or role == "root" else "sconosciuto"
        waiting[label] = tls_code(detail.get("reason"))
        print("Motivo TLS", name, label, waiting[label], flush=True)
    detail = tx.get("reason")
    code = detail if name == "storage-ca" and valid_code(detail) else tls_code(detail)
    if tx.get("reason"):
        print("Motivo TLS", name, code, flush=True)
    return dict(phase=phase, caPhase=ca_phase, result=result, reason=code, waiting=waiting,
                resume=field("resume", phases), passed=sorted(k for k in tx.get("passed", []) if k in IMPACT or k == "root"),
                completed=len(tx.get("completed", {})), due=bool(tx.get("due")))


def storage_reason(inventory, tx):
    """Only corroborate the current manager failure with its own receipt."""
    from tools.cert_autorenew.common import valid_code
    path = Path(inventory["storageRoot"])/"state/status.json"
    try:
        receipt = load(path)
    except (OSError, ValueError):
        return
    if (isinstance(receipt, dict) and tx.get("attempt") and receipt.get("attempt") == tx["attempt"]
            and receipt.get("status") == "ERRORE" and receipt.get("reason") == tx.get("reason")
            and valid_code(tx.get("reason"))):
        print("Motivo TLS storage ERRORE", tx["reason"], flush=True)


def authority_wait(root, progress, message, planned=False):
    # Each poll is a separate process. Ignore attempts, timestamps and retry counters.
    from tools.cert_autorenew import adapters
    path = root/"authority-wait.json"
    last = load(path) if path.exists() else {}
    count = last["count"]+1 if last.get("progress") == progress and not planned else 1
    adapters.save(path, dict(progress=progress, count=count))
    if count >= TLS_STALL:
        stop = f"TLS fermo per {count} tentativi. {message}"
        reason(stop)
        raise ValueError(stop)
    raise TimeoutError(message)


def rotate_authority(root):
    """Only timer invocations of controlla may start, advance or finish these transactions."""
    from tools.cert_autorenew import adapters, authority, identity, manager, runtime, settings
    table = load(root/"new/tls.json")
    inv, rows = table["inventory"], table["rows"]
    require(inv["generation"] == root.name and Path(inv["root"]) == root/"new", "Generazione TLS inattesa")
    timer = "ouf-certificati.timer"
    owners = delegates(rows)
    require(owners in ({"storage":"storage-ca"}, {"storage":"storage-ca", "r3-provider":"r3-ca"}),
            "Delegati TLS inattesi")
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
    settings.resolve(rows, config)
    put(root/"new/certificate-settings.json", json.dumps(config).encode())
    before = load(baseline)
    # One snapshot for all owners, even if systemd refuses the next start.
    journal = tls_journal(root)
    items = journal["items"]
    tx = items.get("ca", {})
    delegated = {k:items.get(k, {}) for k in owners}
    states = {"ca": tx, **{owners[k]:v for k,v in delegated.items()}}
    progress = {name:authority_progress(name, row) for name, row in states.items()}
    if any(row.get("blocked") for row in states.values()):
        raise ValueError("TLS_BLOCKED")
    # The manager retries on its own, after a quarter of an hour at least. Until then nothing can advance.
    planned = any(row.get("phase") == manager.WAIT and row.get("retry", 0) > time.time() for row in states.values())
    if planned:
        print("Motivo TLS attende il nuovo tentativo già previsto", flush=True)
        storage_reason(inv, delegated["storage"])
    services.start_timer(timer)
    source = "Onboarding" if inv.get("certificateSettings") else "locale"
    applied = journal.get("settings") == config
    progress.update(applied=applied, observed=observed.exists(), downloading=journal.get("download") == manager.WAIT)
    if not applied:
        status = "download in attesa" if progress["downloading"] else "tempi di prova non acquisiti"
        print("Motivo TLS", source, status, flush=True)
        authority_wait(root, progress, source + " " + status)
    def complete(phase):
        return all(t.get("phase") == manager.DONE and t.get("caPhase") == phase and
                   t.get("force") is False and t.get("renewCA") is False for t in delegated.values())
    if not observed.exists():
        if tx.get("phase") != authority.HOLD or not complete("overlap"):
            authority_wait(root, progress, "Attesa della doppia fiducia", planned)
        require(tx["until"] > tx["latest"] and tx["old"] == inv["caSha256"], "Sovrapposizione TLS")
        after = {k:d213.sha(path.read_bytes()) for k,path in paths.items()}
        require(all(after[k] != before[k] for k in owners), "Autorità delegata invariata")
        adapters.save(observed, after)
        raise TimeoutError("Attesa del prossimo ciclo")
    if tx.get("phase") != manager.DONE or not complete("finished"):
        authority_wait(root, progress, "Attesa del ritiro", planned)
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
        commit = services.run("/usr/bin/git", "-C", REPO, "rev-parse", "HEAD")
        require(re.fullmatch("[a-f0-9]{40}",commit) and site["domain"].endswith(".test")
                and site["iamHost"].endswith(".test"), "Distinta fuori laboratorio")
        base = root/"a2-base.json"
        save(base,dict(repository="GioNob/ouf-deploy", repositoryId=1, environmentId=1, reviewerIds=[1],
                       branch="main", commit=commit, environment="ouf-vps-privileged", runner="ouf-lab-a2",
                       runnerName=root.name+"-a2", socket=site["dockerSocket"], modules={},
                       gateway=first_site.gateway_admin(site)))
        inputs = dict(images=cfg, sources=cfg["sources"], site=str(root/"new/inbox/sito.json"),
                      policy=str(policy_file(root)), a2Base=str(base), semanticService="lab_semantic",
                      addresses=first_site.addresses(site["postgres"]["subnet"], ETCD_SUBNET))
        host = prova_a2.Host(root,site,inputs,label,engine,lambda *args: tls(root,*args))
        host.health = lambda code: check_health(root,code)
        super().__init__(host)
        self.lab = root

    def expose(self, role, ip, port):
        host = self.s["iamHost"] if role == "iam" else self.s["domain"]
        require(host.endswith(".test") and addresses(self.s)[host] == ip and
                port == self.s["iamPort" if role == "iam" else "gatewayPort"], "Ingresso fuori laboratorio")

    def start(self, role, args, image, expected):
        path = self.lab/(role+".cid")
        if path.exists():
            previous = load(path)
            require(expected in (None, previous), "Identita cambiata "+role)
            expected = previous
        cid = super().start(role, args, image, expected)
        save(path, cid)
        return cid

    def start_window(self):
        host = self.h
        with phase(5):
            if "materiali" not in host.state["done"]:
                infrastructure(self.lab)
            host.stage("materiali")
        with phase(11):
            host.stage("etcd",lambda:self.etcd(None))
            cid = host.stage("gateway",lambda:self.apisix(True,None))
            if prova_a2.marker(host,"gateway").exists() and "banche" not in host.state["done"]:
                self.apisix(True,cid)
                prova_a2.verify_cut(host,"gateway")
        with phase(6):
            host.stage("a2")
        with phase(7):
            host.stage("banche")
        def iam():
            host.approve_iam()
            identity = self.iam(None)
            # These synthetic timer units live in /run, systemd cannot enable them persistently.
            (host.root/"renewals").mkdir(mode=0o700, exist_ok=True)
            try:
                refresh(host.draft, installed=host.root)
            finally:
                for timer in host.state["done"]["materiali"]:
                    services.start_timer(timer)
            return identity
        with phase(4):
            host.stage("iam",iam)
        with phase(11):
            host.stage("proxy",lambda:self.apisix(False,None))
            host.stage("control",lambda:self.control(None))
        with phase(10):
            try:
                host.stage("moduli")
            except prova_a2.AvvioComplete:
                return
            raise ValueError("AVVIO non osservato")

    def complete_window(self):
        host = self.h
        with phase(12):
            refresh(host.created)
            host.stage("moduli")
        with phase(16):
            receipt = host.stage("lettori")
            save(self.lab/"lettori.json",receipt)
        with phase(17):
            host.stage("catalogo")
        with phase(16):
            refresh(host.live)
            host.resume_opening()
            prova_a2.verify_window(host)
            check_health(self.lab,0)


def verify_readers(root, batch, observe=None):
    receipts = load(root/"lettori.json")
    evidence.verify(SimpleNamespace(docker=docker), batch, receipts)
    ids = {r["cid"] for r in receipts.values()}
    require(len(ids) == len(READERS), "Identita lettori non distinte")
    ctx = evidence.gateway_context(root/"new")
    for row in batch["readers"].values():
        evidence.check_reader(row, ctx, observe)
    return ids


def reader(root, out, role):
    return lettura.service(root/"new", load(out/"d213.json"), role, "lab_"+role)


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


def check_health(root, code):
    """Observe MCP before the interruption, while stopped and after A5 resumes."""
    from scripts.a5 import salute
    base = root/"new"
    live = base/"servizi/live"
    live.mkdir(parents=True, exist_ok=True)
    put(live/"d213.json", (root/"live/d213.json").read_bytes())
    command = salute.configure(base, code_root(root), dict(disabled="banco senza copie"))
    result = subprocess.run([command, "moduli"], capture_output=True, text=True, timeout=75)
    label = "fermo" if code else "sano"
    require(result.returncode == code and "OUF moduli — "+label in result.stdout
            and "Disponibilità mcp — "+label in result.stdout, "ouf-salute "+label)
    print("ouf-salute moduli", label, flush=True)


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


def connection_limits(root, peer):
    from tools.module_release.pg_capacity import CONNECTIONS
    roles = {k:v[1] for k,v in peer["databaseRoles"].items()}
    roles.update({"evidence_"+k:v for k,v in peer["evidenceRoles"].items()})
    require(roles.keys() == CONNECTIONS.keys() and len(set(roles.values())) == len(roles),
            "Inventario ruoli PostgreSQL")
    actual = json.loads(lab_query(root, "onboarding",
        "SELECT json_object_agg(rolname,rolconnlimit) FROM pg_catalog.pg_roles"))
    require(all(actual.get(user) == CONNECTIONS[k] for k,user in roles.items()),
            "Limiti di connessione PostgreSQL discordanti")


def audit_result(doc):
    from tools.collaudo.report import OK, display
    display(doc)
    # The filter in prova_step.sh keeps only "Motivo" lines. Report rows hold constant text, never received values.
    for row in doc["controlli"]:
        if row["esito"] != OK and not row.get("limite"):
            reason(" ".join(("collaudo", row["area"], row["punto"], row["esito"], row["motivo"])))
    if doc["codice"] == 75:
        raise TimeoutError
    require(doc["codice"] == 0, "Configurazione diversa dalla distinta")


def collaudo(root):
    from tools.collaudo import main
    audit_result(main.run(root, "leggi", bench=True))


def verify_application(root, report, src, receipt):
    from tools.collaudo.main import application
    path = root/"ricevuta-percorso.json"
    save(path, receipt)
    report.pins["distinta"] = contract.digest(src.batch)
    for left in reversed(range(12)):
        before = len(report.rows)
        application(report, path, src)
        if report.result()["codice"] != 75 or not left:
            return
        # A database still busy with the last list answers later. Keep only the last reading.
        del report.rows[before:]
        time.sleep(10)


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
        connection_limits(root, peer)
        require(instance.system_id(peer,peer["postgresCid"]) == peer["system"] != peer["sourceSystem"], "PostgreSQL")

    def storage():
        profile = load(out/"storage.json")
        folder = Path(profile["root"])
        sea.g.site.configure(folder/"site.json")
        doc = load(folder/profile["configDir"]/"s3.json")
        sea.g.verify(profile,doc,False)

    def transport():
        from tools.collaudo import prove_network
        from tools.collaudo.wire import Patience
        from tools.collaudo.readers import Installed
        from tools.collaudo.report import Report
        src = Installed(root, bench=True)
        report = Report("Gateway verso MCP")
        with report.reading(3, "Gateway verso MCP"):
            prove_network.mcp_transport(src, src.tls_table(), report, Patience())
        audit_result(report.result())

    checks.update(lettori=lambda:verify_readers(root, load(out/"d213.json")), configurazione_installata=lambda:collaudo(root), trasporto=transport, postgres=postgres, seaweedfs=storage, M8_TLS=m8, gateway=lambda:site_access.live(
                      site, root/"new", successor=ca, initial=True),
                  tokens=lambda:refresh(root/"created"), authorization=lambda:Laboratory(root,site,load(root/"lock.json"),label).h.authorization(True),
                  catalogo=publication, separazione=lambda:separation(root,site,label))
    missing = []
    for name, probe in checks.items():
        try:
            probe()
            print("OK",name)
        except Exception as exc:
            reason("manca "+name+" "+prova_postgres.reason(exc))
            # A Stop raised "from" a check keeps the real point in its cause.
            cause = traceback.extract_tb(exc.__cause__.__traceback__) if exc.__cause__ else []
            for frame in [*traceback.extract_tb(exc.__traceback__)[-3:],*cause[-3:]]:
                path = Path(frame.filename)
                if path.is_relative_to(Path(__file__).resolve().parents[2]):
                    print("Posizione",path.name,frame.lineno,type(exc).__name__,flush=True)
            missing.append(exc)
    print("Ricevute Ingestion/UDP verificabili con ontopia_check dopo la prima pratica CSV.")
    # A Stop is final unless it also declares a wait. Retrying it would only consume the time limit.
    if any(isinstance(exc,(ValueError,machine.Stop)) and not isinstance(exc,TimeoutError) for exc in missing):
        raise ValueError("Verifiche discordanti")
    if missing:
        raise TimeoutError


def catalog_command(root, config, action="verify", *, timeout=100):
    from tools.ontopia_egress import live
    require(live.read(live.REQUEST) == config and config["gateway"]["installation"] == root.name,
            "LIVE_CATALOG_CONFIGURATION_INVALID")
    env = dict(os.environ,PYTHONPATH=load(root/"lock.json")["sources"]["gateway"])
    # The ordinary CLI locks against the timer and validates both peers.
    return json.loads(run(sys.executable,"-B","-m","tools.ontopia_egress.live",action,env=env,timeout=timeout))


def catalog_fault(root):
    """Name where each catalogue command stops. The commands themselves print only the error type."""
    probe = """
import fcntl, sys, traceback
from pathlib import Path
from tools.ontopia_egress import live
with open("/run/"+live.f.UNIT+".lock", "a") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    print("Motivo Porta avviso", (live.ROOT/"alert").exists())
    for action in ("refresh", "verify"):
        try:
            live.run(action)
            print("Motivo Porta", action, "riuscita")
        except Exception as error:
            for frame in traceback.extract_tb(error.__traceback__)[-4:]:
                print("Motivo Porta", action, Path(frame.filename).name, frame.lineno, type(error).__name__)
"""
    env = dict(os.environ,PYTHONPATH=load(root/"lock.json")["sources"]["gateway"],
               DOCKER_HOST="unix:///var/run/docker.sock")
    try:
        out = subprocess.run([sys.executable,"-B","-c",probe],env=env,timeout=100,capture_output=True,text=True,
                             cwd=Path(__file__).resolve().parents[2])
        # Without output the probe itself failed. Only the error type, never the message.
        last = (out.stderr.strip().splitlines() or [""])[-1].partition(":")[0]
        out = out.stdout.strip() or "Motivo Porta diagnosi "+re.sub(r"[^A-Za-z0-9_.]","",last)[:60]
    except (OSError, subprocess.SubprocessError) as error:
        out = "Motivo Porta diagnosi "+type(error).__name__
    print(out,flush=True)


def catalog_ready(root, config):
    expected = {c["id"] for c in config["fence"]["catalogs"]}
    require(expected, "Nessun catalogo configurato")
    until = time.monotonic()+120
    reason = "verifica non riuscita"
    while (remaining := until-time.monotonic()) > 0:
        try:
            result = catalog_command(root,config,timeout=min(100,remaining))
        except (TimeoutError, subprocess.TimeoutExpired):
            result = {}
        active = result.get("destinations")
        if result.get("verified") is not True:
            reason = "verifica non riuscita"
        elif not isinstance(active,dict) or active.keys()!=expected:
            reason = "elenco delle destinazioni diverso dalla configurazione"
        elif not all(value is True for value in active.values()):
            reason = "una o più destinazioni non sono attive"
        else:
            return
        time.sleep(max(0,min(5,until-time.monotonic())))
    message = "Porta dei cataloghi non pronta dopo 120 secondi, " + reason
    print("Motivo",message,flush=True)
    catalog_fault(root)
    raise TimeoutError(message)


@contextmanager
def port_off(root, config):
    from tools.ontopia_egress import live, private_bridge as net
    restored = False
    def resume():
        nonlocal restored
        if not restored:
            require(not net.inspect(config,net.f.APP),"LIVE_CATALOG_CONFIGURATION_INVALID")
            run("systemctl","start",live.TIMER)
            restored = True
            catalog_ready(root,config)

    catalog_ready(root,config)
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
            catalog_ready(root,config)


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
    work = root/"new/servizi"
    for name in reversed(MODULES):
        path = work/("rilascio-"+name+".sha256")
        if path.exists():
            stop_label("ouf.install.plan="+path.read_text().strip())
    stop_label(label)
    owner = root/"new"/root.name/"owner.json"
    if owner.exists():
        stop_label(sea.g.LABEL+"="+load(owner)["nonce"])
    if (work/"rilascio-banche.sha256").exists():
        stop_label("ouf.postgres.plan="+contract.digest(load(draft)["instancePlan"]))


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
    from prova_percorso import Sample, LABEL, PUBLIC, PLAN, SEPARATOR, REFERENCE_LIMIT
    # The companion has a material key, never the source's local identifier.
    sample = Sample(single=True, tag=tag)
    sample.header = source.header[1:]
    # UDP offers a key only to who may read it, and the owner's role reads public columns only.
    sample.public_fields = PUBLIC
    sample.rows = [row[1:] for row in sample.accepted]
    col = source.header.index(LABEL)
    sample.rows[1][0] = source.accepted[1][col]
    pages = source.accepted[2][col].split(SEPARATOR)
    require(len(pages) == len(set(pages)) == REFERENCE_LIMIT+1, "Campione di paginazione")
    for row, value in zip(sample.rows[2:2+len(pages)],pages,strict=True):
        row[0] = value
    # CSV keys trim Unicode White_Space only. The reference profile
    # additionally trims the ASCII information separators (Mode.trim).
    # Two distinct material identities therefore offer one comparison key.
    ambiguous = source.accepted[3][col]
    sample.rows[0][0] = ambiguous
    sample.rows[-2][0] = ambiguous + "\x1f"
    require(len({row[0] for row in sample.rows}) == len(sample.rows), "Identità ripetuta")
    sample.held = 0
    # MCP binds the published property and derives IDENTITY. Only LOCAL_KEY takes a target.
    sample.identity = dict(grain=PLAN["grain"],key=[LABEL],reason="Identità confermata sull’intera proprietà.")
    sample.freeze()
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


def udp_wait(owner,state,previous=None):
    # A scheduler lease is not a retry deadline. Observe the settled failure.
    waiting = previous
    while True:
        current = state(owner)
        if previous:
            recovery(previous,current)
        if current["state"] != "RUNNING":
            break
        if waiting:
            require(current["now"] >= waiting["due"], "Tentativo UDP anticipato")
        previous = current
        owner.pause(0.5)
    require(current["state"] == "WAITING" and current["dependency"] == "UDP"
            and current["due"] is not None, "Attesa UDP non persistita")
    if waiting:
        require((current["attempts"] == waiting["attempts"] and current["due"] == waiting["due"])
                or (current["attempts"] > waiting["attempts"] and current["due"] > waiting["due"]
                    and current["now"] >= waiting["due"]), "Scadenza UDP discordante")
    return current


def saturation(pilot, state, previous=None):
    from prova_percorso import receipts
    target = pilot.target
    require(pilot.practice[0] != target.practice[0], "Pratiche non indipendenti")
    # Reach the slow lane through real transient failures. No changes to the queue or its clock.
    slow = udp_wait(pilot,state,previous)
    while slow["attempts"] < 4:
        pilot.pause(max(0,slow["due"]-slow["now"])+0.1)
        waiting_read(pilot)
        previous,slow = slow,udp_wait(pilot,state,slow)
        require(slow["attempts"] > previous["attempts"], "Tentativo UDP non osservato")
    waiting_read(target)
    fast = udp_wait(target,state)
    require(fast["state"] == slow["state"] == "WAITING" and fast["dependency"] == slow["dependency"] == "UDP"
            and fast["active"] == 0 and fast["affected"] == 2 and slow["due"] > fast["due"],
            "Attese non distinte")
    # Repeated early reads must not occupy workers or move the retry deadline.
    for _ in range(8):
        waiting_read(pilot)
    receipts(target)
    check = state(pilot)
    recovery(slow,check)
    if check["active"] and check["now"] >= fast["due"]:
        # Only the fast practice may have become due during the eight reads.
        require(check["active"] == 1 and check["state"] == "WAITING"
                and check["attempts"] == slow["attempts"] and check["due"] == slow["due"],
                "Attesa non isolata")
        previous,fast = fast,udp_wait(target,state,fast)
        require(fast["attempts"] > previous["attempts"] and fast["due"] < slow["due"]
                and fast["affected"] == 2, "Pratica veloce rallentata")
        check = udp_wait(pilot,state,check)
    require(check["state"] == "WAITING" and check["attempts"] == slow["attempts"] and check["due"] == slow["due"]
            and check["active"] == 0 and check["now"] < slow["due"],"Attesa non isolata")
    return slow,fast


def udp_done(before,after):
    # A READY read can start a fresh cycle after the scheduler has already
    # completed DISCOVER. Only a new began timestamp proves such a reset.
    require(after["state"] == "DONE" and after["now"] >= before["due"], "Ripresa UDP anticipata")
    if after["attempts"] == 1 and after.get("began") != before.get("began"):
        require(before["began"] < before["due"] <= after["began"] <= after["now"]
                and after["remaining"] <= 86400, "Nuovo ciclo UDP anticipato")
        before = dict(before,attempts=0,remaining=86400)
    recovery(before,after)
    require(after["attempts"] > before["attempts"], "Tentativo UDP non osservato")


def gradual_recovery(pilot,state,slow,fast):
    target = pilot.target
    # Poll both as soon as the peer returns. A single simultaneous restart must fail this check.
    waiting_read(pilot)
    no_questions(target)
    first,second = state(target),state(pilot)
    udp_done(fast,first)
    recovery(slow,second)
    require(first["now"] < slow["due"] and second["state"] == "WAITING" and second["attempts"] == slow["attempts"]
            and second["now"] < second["due"] == slow["due"] and second["affected"] == 1,
            "Ripresa simultanea o anticipata")
    pilot.pause(second["due"]-second["now"])
    require(questions(pilot)["items"],"Proposta assente alla ripresa")
    last = state(pilot)
    udp_done(second,last)
    require(last["active"] == 0, "Ripresa incompleta")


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


def related_read(pilot, args, *, access=None, token=None):
    """Keep the caller, direction and cursor across an MCP wait."""
    from prova_percorso import WAIT, poll_delay, rejected_arguments
    tool, sent = RELATED, args
    while True:
        if access is None:
            result = pilot.rpc("tools/call",name=tool,arguments=sent)
        else:
            status,result = access.rpc(token,"tools/call",name=tool,arguments=sent)
            if status in (403,404) and tool == RELATED:
                return None
            require(status == 200,"Risposta MCP inattesa")
            rejected_arguments(tool,sent,result)
        if tool == RELATED and not result.get("isError"):
            return result
        body = result.get("structuredContent") or json.loads(result["content"][0]["text"])
        nxt = body.get("next") or {}
        if result.get("isError") and (body.get("retryable") is False or
                body.get("retryable") is not True and nxt.get("action") != "POLL"):
            require(access is not None and tool == RELATED, "Consultazione dei collegamenti rifiutata")
            return result
        if tool == WAIT and (body.get("observation") or {}).get("hits") is not None:
            require(not result.get("isError"),"Pagina MCP non verificata")
            return dict(structuredContent=dict(body["observation"],next=nxt))
        require(nxt.get("action") in ("POLL","CALL_TOOL") or not nxt and body.get("retryable") is True,
                "Ripresa MCP non offerta")
        tool, sent = nxt.get("tool",RELATED), nxt.get("arguments",args)
        require(tool == RELATED and sent == args or tool == WAIT and sent.get("waitRef")
                and sent.get("resumeArguments",args) == args, "Ripresa MCP cambiata")
        pilot.pause(poll_delay(body,nxt) or (5 if result.get("isError") else 0))


def related_pair(pilot, pair, expected, *, access=None, token=None):
    from prova_percorso import uuid
    edges = set()
    for args, target in searches(pair):
        result = related_read(pilot,args,access=access,token=token)
        require(result is not None, "Consultazione dei collegamenti negata")
        rows = hits(result)
        require([row["urbanObjectId"] for row in rows] == ([target] if expected else []),
                "Destinazione del collegamento discordante")
        edges.update(uuid(row["relationshipId"]) for row in rows)
    require(len(edges) == int(expected), "Relazione discordante nei due versi")
    return next(iter(edges),None)


def reference_users(root):
    from tools.collaudo import prove_access
    from tools.collaudo.readers import Installed
    from tools.collaudo.report import Report
    from tools.collaudo.wire import Patience
    return prove_access.Access(Installed(root,bench=True),Report("collegamenti"),Patience()).open()


def doubts_page(users, role=None, expected=(200,)):
    session = users.people
    role = role or users.plan["roles"]["riferimenti"]
    base = session.public
    session.send(session.login(base+"/oauth2/authorization/ouf-ths",
                               base+"/login/oauth2/code/ouf-ths",users.users[role]))
    response = session.send(base+"/trusted-human/reference-doubts/api/page",
                            headers={"Accept":"application/json"},expected=expected)
    require(response.status_code in expected, "Autorità sui dubbi discordante")
    return response


def doubts_hidden(users, role=None):
    """Without the role UDP shows an empty page: it hides the groups instead of refusing."""
    response = doubts_page(users,role,(200,403))
    if response.status_code == 200:
        page = response.json()
        require(page["contract"] == "ReferenceDoubtsV1" and page["groups"] == 0 and not page["items"]
                and page["nextPage"] is None, "Autorità sui dubbi discordante")


@contextmanager
def revoke_during_pause(users):
    doubts_page(users)
    role = users.plan["roles"]["riferimenti"]
    def revoke():
        users.people.revoke_role(users.users[role],role)
        users.people.logout(users.users[role])
    yield revoke
    doubts_hidden(users)


def related_denied(result):
    from tools.collaudo.prove_access import refusal
    if result is None:
        return True
    status, body = refusal(result)
    require(not body.get("hits"), "Collegamenti nel diniego MCP")
    return status == 403


def reference_matrix(access, pair, edge, pilot=None):
    holder = access.plan["roles"]["titolare"]
    require(len(access.users) == 9 and holder in access.users, "Matrice utenti incompleta")
    for role in access.users:
        token = access.connector_token(role)
        if role == holder:
            require(related_pair(pilot,pair,True,access=access,token=token) == edge,
                    "Il secondo titolare vede un collegamento diverso")
            continue
        for args,_ in searches(pair):
            result = related_read(pilot,args,access=access,token=token)
            if related_denied(result):
                continue
            if result.get("isError"):
                # UDP may hide the anchor itself even when MCP admitted the caller.
                _,body = relation_reply(result)
                require((body.get("Status"),body.get("Code")) in
                        ((404,"OWNER_REQUEST_FAILED"),(403,"NOT_AUTHORIZED"))
                        and not body.get("hits"), "Diniego UDP non verificato")
            else:
                require(not hits(result),"Relazione riservata accessibile")


def pause_discovery(root,pilot):
    import prova_percorso as csv
    from prova_iam import Lab
    from prova_sentinelle import observe_versions
    def state(owner):
        practice = csv.uuid(owner.practice[1])
        snapshot = lab_query(root,"onboarding",f"""
            SELECT json_build_object('state',w.state,'attempts',w.attempts,
              'now',extract(epoch from clock_timestamp()),'due',extract(epoch from w.due),
              'began',extract(epoch from w.began),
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
    rt = instance.Docker(plan)
    doc = rt.inspect(plan["container"])
    cid = doc["Id"]
    containers = set(docker("ps","-q","--no-trunc").splitlines())
    require(cid in containers and doc["State"]["Running"], "Servizio fermo")
    batch = csv.installed_module(root/"created","udp",doc)
    with reference_users(root) as users, revoke_during_pause(users) as revoke:
        try:
            docker("stop","--time","15",cid,timeout=30)
            waiting_read(pilot)
            before = udp_wait(pilot,state)
            csv.restart_service(pilot,root,sys.modules[__name__],"onboarding",containers)
            before = udp_wait(pilot,state,before)
            for owner in (pilot,pilot.target):
                owner.ths = Lab(root,owner.ths.site)
                owner.renew = 0
                observe_versions(owner)
            slow,fast = saturation(pilot,state,before)
            revoke()
            fast = udp_wait(pilot.target,state,fast)
            require(fast["due"] < slow["due"], "Pratica veloce rallentata")
        finally:
            csv.resume_module(batch,"udp",rt,(cid,doc["State"]["StartedAt"]))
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


def human_proposal(pilot, tool, key, args):
    """Same owner commands via the private Gateway, on sites reserving proposals to THS."""
    from tools.site_profile.human import PROPOSALS
    routes = {PROPOSALS[op]:op for op in ("create","validate","review")}
    require(routes.keys().isdisjoint(pilot.scopes), "Scope proposte discordanti")
    operation = routes["ouf."+tool]

    def send():
        # authorize clears cookies. Keep the session used to review the card intact.
        session = pilot.chat
        token = session.authorize(list(routes),"titolare","ths",pilot.base+"/login/oauth2/code/ouf-ths")
        response = session.send(session.internal+"/api/semantic/v1/proposal-commands/"+operation,"POST",
                                headers={"Authorization":"Bearer "+token["access_token"],"Idempotency-Key":key},
                                json=args,expected=(400,401,403,404,409,412,422))
        try:
            body = response.json()
        except ValueError:
            body = None
        if response.status_code != 200:
            body = body if isinstance(body,dict) else {}
            body.setdefault("state","HTTP_"+str(response.status_code))
            return True,body
        return False,body

    return pilot.retry(send)


def relation_reply(result):
    body = result.get("structuredContent")
    if not body:
        try:
            body = json.loads(result["content"][0]["text"])
        except (ValueError,TypeError,KeyError,IndexError):
            body = None
    return result.get("isError",False),body


def publish_relation(pilot, proposal):
    """Ordinary single revision followed by the owner's two THS actions."""
    from prova_percorso import uuid
    iri = proposal["semanticId"]
    error = "Revisione della relazione ordinaria discordante"

    def command(tool, **args):
        key = pilot.command_id(tool+"/"+iri)
        side = "diretta" if "inverseRef" in proposal["definition"] else "inversa"
        while True:
            if tool in pilot.tools:
                failed,body = relation_reply(pilot.rpc("tools/call",name=tool,arguments=dict(commandKey=key,**args)))
            else:
                failed,body = human_proposal(pilot,tool,key,args)
            body = body if isinstance(body,dict) else {}
            nxt = body["next"] if isinstance(body.get("next"),dict) else {}
            state = body.get("state")
            reason_code = body.get("reasonCode") or nxt.get("reasonCode")
            retry = body.get("retryable")
            wait = (retry is True or nxt.get("action") == "POLL" or
                    any(value in ("ADMISSION_WINDOW_BUDGET_EXHAUSTED","SEMANTIC_READ_WINDOW_BUDGET_EXHAUSTED")
                        for value in (body.get("code"),reason_code)))
            if not wait and not failed and state in ("DRAFT","VALIDATED","UNDER_REVIEW"):
                return body
            diagnostic = ["Attesa" if wait else "Verificare",tool,side]
            for name,value in (("state",state or body.get("status")),("code",body.get("code")),("reasonCode",reason_code)):
                if isinstance(value,str) and re.fullmatch("[A-Z][A-Z0-9_]{2,79}",value):
                    diagnostic.extend((name,value))
            if type(retry) is bool:
                diagnostic.extend(("retryable",str(retry).lower()))
            print("Motivo",*diagnostic,flush=True)
            require(wait,error)
            delays = (source.get(field) for source in (body,nxt) for field in ("retryAfterSeconds","pollAfterSeconds"))
            pilot.pause(max((d for d in delays if type(d) is int and d > 0),default=5))

    if iri not in pilot.ordinary_reviews:
        draft = command("semantic.propose",**proposal)
        revision = uuid(draft["revisionId"])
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
    # D-180 publishes the class from the mirror. A failed validation would itself
    # become a durable receipt, so wait before issuing either proposal.
    address = f"""
        SELECT EXISTS (
          SELECT FROM ouf_sem.semantic_artifact a
          JOIN ouf_sem.artifact_active_revision ar USING (artifact_id)
          JOIN ouf_sem.artifact_revision r USING (artifact_id,revision_id)
          JOIN ouf_sem.semantic_publication_member m USING (revision_id,semantic_id)
          WHERE a.semantic_id='{csv.ADDRESS}' AND a.artifact_type='CLASS'
            AND a.retired_at IS NULL AND r.lifecycle_status='ACTIVE'
            AND m.publication_set_id=(SELECT publication_set_id FROM ouf_sem.semantic_publication_set
                                      WHERE status='PUBLISHED' ORDER BY publication_no DESC LIMIT 1))
    """
    while (published := lab_query(root,"semantic",address)) != "t":
        require(published == "f", "Stato della classe non verificato")
        print("Motivo Attesa ADDRESS_NOT_PUBLISHED",flush=True)
        pilot.pause(5)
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
    from prova_percorso import LABEL, SEPARATOR
    ordinal = pilot.sample.header.index(LABEL)
    examples = [dict(row=n,values=[r[ordinal]],citations=[
                    dict(parts=[part],effect="LOOKUP") for part in r[ordinal].split(SEPARATOR)])
                for n,r in enumerate(pilot.sample.accepted[:20])]
    settings = dict(profileId="p1",separator=SEPARATOR,placeholders=[],visibility="RESTRICTED",precisionConfirmed=False)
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


def active_index(root, source, target, receipt):
    """Follow UDP ReferenceRules.receipt and LotReferenceIndex.parse."""
    from prova_percorso import uuid, hash_ref, positive
    rule, decision = uuid(receipt["ruleId"]), uuid(receipt["decisionRef"])
    version = receipt["version"]
    require(positive(version), "Versione della regola")
    key = hash_ref(lab_query(root,"onboarding",f"""
        SELECT template_hash FROM ouf_onboarding.csv_reference_decision
        WHERE decision_ref='{decision}' AND rule_id='{rule}' AND choice='CONFIRM' AND version={version}
    """))
    tenant = source.tenant.encode().hex()
    # PREPARING remains the plan status even after the installer has
    # promoted pending to active. Recheck both publications on every read.
    head = f"""
        FROM ouf_udp.reference_head h JOIN ouf_udp.reference_plan p USING(event_id)
        LEFT JOIN ouf_udp.lot_reference_install i ON i.tenant_id=h.tenant_id AND i.rule_id=h.rule_id
        WHERE h.rule_id='{rule}' AND h.tenant_id=convert_from(decode('{tenant}','hex'),'UTF8')
    """
    query = f"""
        SELECT json_build_object('version',h.version,'decision',h.payload->>'decisionRef','active',i.active,
          'status', CASE
            WHEN h.payload->>'action'<>'INSTALL' OR h.payload ? 'keyId' OR h.payload->'binding' ? 'keyId'
                 OR i.held THEN 'NEEDS_REVIEW'
            WHEN p.status<>'PREPARING' THEN p.status
            WHEN i.pending IS NULL AND i.active=p.spec AND p.checked_no=p.change_no
              AND i.active->>'version'=h.version::text AND i.active->'binding'=h.payload->'binding'
              AND i.active->>'keyId'=p.key_id THEN 'ACTIVE'
            ELSE 'PREPARING' END)
        {head}
    """
    while True:
        raw = lab_query(root,"udp",query)
        if raw:
            row = json.loads(raw)
            if positive(row["version"]) and row["version"] < version:
                source.pause(5)
                continue
            require(positive(row["version"]) and row["version"] == version and row["decision"] == decision,
                    "Regola superata o decisione UDP discordante")
            if row["status"] == "ACTIVE":
                result = read_postings(root,source,target,head,rule,decision,version,key,row["active"])
                if result is not None:
                    return result
            else:
                require(row["status"] in ("WAITING","WAITING_TARGET","PREPARING"),
                        "Regola UDP non attivabile, verificare consegna e revisione")
        source.pause(5)


def read_postings(root,source,target,head,rule,decision,version,key,plan):
    from prova_percorso import positive
    binding, spec = plan["binding"], plan["binding"]["spec"]
    require(plan["version"] == version and plan["id"] == rule and plan["keyId"] == key
            and plan["rule"]["attiva"] is True and plan["rule"]["decisionRef"] == decision
            and spec["direction"] == "OUTBOUND" and spec["visibility"] == "RESTRICTED"
            and binding["sourceId"] == source.practice[0] == source.receipt[0]
            and spec["target"]["sourceId"] == target.practice[0] == target.receipt[0],
            "Piano attivo diverso dalla consegna")
    pin = H(plan)
    # The receipt's visibleHash is what readers see. UDP keys its rows with another
    # hash and never shows it: pin the published sequence of each list instead.
    a,b = source.receipt[3],target.receipt[3]
    require(positive(a) and positive(b), "Versione di un elenco")
    # Both sides must be current in the same statement. Only hashes and
    # object identities leave the posting index. No raw CSV cells.
    snapshot = lab_query(root,"udp",f"""
        SELECT json_build_array(i.active, (SELECT coalesce(json_agg(
                    json_build_array(l.offered,l.origin,x.canonical_type,l.key_hash)), '[]'::json)
            FROM ouf_udp.lot_reference_posting l
            JOIN ouf_udp.lot_visible_object x ON x.visible_hash=l.visible_hash AND x.urban_object_id=l.origin
            JOIN ouf_udp.lot_current c ON c.tenant_id=x.tenant_id AND c.source_id=x.source_id AND c.visible_hash=l.visible_hash
            WHERE l.plan='{pin}' AND x.tenant_id=h.tenant_id
              AND ((NOT l.offered AND c.seq={a} AND x.source_id=h.source_id)
                OR (l.offered AND c.seq={b} AND x.source_id=h.payload#>>'{{binding,spec,target,sourceId}}'))))
        {head} AND h.version={version} AND i.active=p.spec AND i.pending IS NULL
          AND p.checked_no=p.change_no AND p.status='PREPARING' AND NOT i.held
    """)
    if not snapshot:
        return None  # The installer reopened the plan between the two read-only snapshots.
    current, postings = json.loads(snapshot)
    require(current == plan, "Indici di un altro piano")
    return plan, postings


def index_groups(source, target, postings, relation):
    """Compare every citation and offer, including unmatched and ambiguous keys."""
    from collections import Counter, defaultdict
    from prova_percorso import LABEL, SEPARATOR, ADDRESS, REFERENCE_LIMIT, uuid
    def key(value):
        # PostgreSQL jsonb::text of the single, synthetic text component.
        return H([value])

    def expected(sample, offered):
        for row in sample.accepted:
            value = row[sample.header.index(LABEL)]
            parts = [value] if offered else value.split(SEPARATOR)
            yield tuple(sorted(key(part.strip()) for part in parts))

    sides = {False:defaultdict(list),True:defaultdict(list)}
    for offered, obj, kind, fingerprint in postings:
        require(type(offered) is bool and kind == ADDRESS, "Tipo indicizzato inatteso")
        sides[offered][uuid(obj)].append(fingerprint)
    citations = list(expected(source,False))
    material = list(expected(target,True))
    for offered, wanted in ((False,citations),(True,material)):
        seen = Counter(tuple(sorted(keys)) for keys in sides[offered].values())
        if seen != Counter(wanted):
            missing, extra = Counter(wanted)-seen, seen-Counter(wanted)
            print("Motivo indice","offerta" if offered else "citazione","attese",len(wanted),"presenti",seen.total(),
                  "mancano",[len(k) for k in missing.elements()],"in piu",[len(k) for k in extra.elements()],flush=True)
        require(seen == Counter(wanted),
                "Indici della regola incompleti o discordanti")
    offers = defaultdict(list)
    for obj, (fingerprint,) in sides[True].items():
        offers[fingerprint].append(obj)
    def pairs(index, count):
        keys = citations[index]
        anchors = [obj for obj,values in sides[False].items() if tuple(sorted(values)) == keys]
        targets = [obj for fingerprint in keys for obj in offers[fingerprint]]
        require(len(anchors) == 1 and len(targets) == len(set(targets)) == count,
                "Numero di corrispondenze UDP inatteso")
        return [[anchors[0],ADDRESS,obj,ADDRESS,relation] for obj in targets]
    linked = pairs(1,int(citations[1] == material[1]))
    if not linked:
        # Even when B changed first, query a visible anchor in each direction.
        origin, = [obj for obj,values in sides[False].items() if tuple(values) == citations[1]]
        destination, = offers[material[1][0]]
        linked = [[origin,ADDRESS,destination,ADDRESS,relation]]
    return linked[0], pairs(2,REFERENCE_LIMIT+1), pairs(3,2)


def paged_links(pilot, pairs):
    from prova_percorso import REFERENCE_LIMIT, uuid, poll_delay
    args,_ = next(searches(pairs[0]))
    args["limit"] = REFERENCE_LIMIT
    expected = {p[2] for p in pairs}
    seen, edges, cursors = set(), set(), set()
    require(len(expected) == len(pairs) > args["limit"], "Campione di paginazione insufficiente")
    while True:
        result = related_read(pilot,args)
        page = result.get("structuredContent") or json.loads(result["content"][0]["text"])
        rows = page["hits"]
        require(isinstance(rows,list) and len(rows) <= args["limit"]
                and type(page["partial"]) is bool and type(page["truncated"]) is bool, "Pagina MCP non valida")
        for hit in rows:
            obj, edge = uuid(hit["urbanObjectId"]), uuid(hit["relationshipId"])
            require(obj in expected-seen and edge not in edges and hit["canonicalType"] in args["targetTypeCodes"],
                    "Collegamento MCP duplicato o inatteso")
            seen.add(obj)
            edges.add(edge)
        cursor = page.get("nextCursor")
        if not (page["truncated"] or page["partial"]):
            require(cursor is None and cursors and seen == expected, "Collegamenti MCP mancanti")
            return
        require(isinstance(cursor,str) and re.fullmatch("[A-Za-z0-9_-]{1,256}",cursor)
                and cursor not in cursors, "Continuazione MCP assente o ripetuta")
        cursors.add(cursor)
        args = dict(args,continuation=cursor)
        nxt = page.get("next") or {}
        require((nxt.get("action"),nxt.get("tool"),nxt.get("arguments")) == ("CALL_TOOL",RELATED,args),
                "Continuazione MCP cambiata")
        pilot.pause(poll_delay(page,nxt))


def installed_pair(root, site, pilot):
    import html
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
    plan, postings = active_index(root,pilot,target,pilot.rule_receipt)
    spec = plan["binding"]["spec"]
    installed_definition(root,[spec[k] for k in ("definitionId","definitionVersion","definitionHash")])
    revision = lab_query(root,"semantic",f"""
        SELECT d.revision_id FROM ouf_sem.reference_definition d
        JOIN ouf_sem.artifact_revision r USING(revision_id) WHERE r.artifact_id='{uuid(spec["definitionId"])}'
          AND r.revision_no={spec["definitionVersion"]}
    """)
    reference_catalog(root,pilot,revision)
    relation = plan["rule"]["relazione"]
    require(relation == list(ordinary_relations(site))[-1]["semanticId"],"Relazione non confermata")
    pair, pages, doubt = index_groups(pilot.sample,target.sample,postings,relation)
    pilot.mark("attiva")
    edge = related_pair(pilot,pair,True)
    paged_links(pilot,pages)
    pilot.mark("pagine")
    pilot.pair = pair
    pilot.mark("andata")
    pilot.mark("ritorno")
    with reference_users(root) as users:
        reference_matrix(users,pair,edge,pilot)
        exercise_doubt(users,pilot,doubt,grant=None)
        role = users.plan["roles"]["titolare"]
        users.people.revoke_role(users.users[role],role)
        token = users.connector_token(role)
        for args,_ in searches(pair):
            result = related_read(pilot,args,access=users,token=token)
            require(related_denied(result), "Consultazione dopo revoca")
        require(related_pair(pilot,pair,True) == edge, "Collegamento cambiato dopo la revoca")
        pilot.mark("revoche")
    pilot.mark("matrice")
    pilot.remember()


def recompose(root,site,pilot,phase):
    """The functional matrix owns two isolated runs, one per order."""
    import prova_percorso as csv
    current = {"source":pilot, "target":pilot.target}
    first,second = reference_order(os.environ.get("OUF_REFERENCE_ORDER","source"))
    steps = ((first,"rottura",False), (second,"ricomposizione",True))
    for role,stage,linked in steps:
        current[role] = csv.replace_list(root,site,current[role],phase,refresh,sys.modules[__name__],
                                         target=role=="target")
        if stage in pilot.observed:
            continue  # Never read a superseded generation after a restart.
        source,target = current["source"], current["target"]
        delivered(source,pilot.rule_receipt)
        plan,postings = active_index(root,source,target,pilot.rule_receipt)
        require(plan["rule"]["relazione"] == pilot.pair[4], "Relazione cambiata al riuso")
        pair,_,_ = index_groups(source.sample,target.sample,postings,pilot.pair[4])
        require(pair[0] == pilot.pair[0] and (pair[2] == pilot.pair[2]) == (target is pilot.target),
                "Continuità degli oggetti discordante")
        related_pair(source,pair,linked)
        pilot.mark("seconda_sorgente" if role == "source" else "seconda_destinazione")
        pilot.mark(stage)
        pilot.remember()
    return current["source"]


def doubt_command(page, rule):
    from uuid import uuid4
    from prova_percorso import uuid, positive, hash_ref
    candidates = [g for g in page["items"] if g["ruleId"] == rule]
    require(len(candidates) == 1, "Dubbio non univoco")
    group, = candidates
    require(group["reason"] == "MULTIPLE" and group["complete"] is True and positive(group["version"])
            and len(group["candidates"]) == 2 and len({uuid(c["optionId"]) for c in group["candidates"]}) == 2,
            "Gruppo non decidibile")
    return dict(contract="ReferenceDecisionV1",commandKey=str(uuid4()),listId=uuid(page["listId"]),
                page=page["page"],groupId=uuid(group["groupId"]),expectedVersion=group["version"],
                groupHash=hash_ref(group["groupHash"]),choice="SELECT",
                optionId=group["candidates"][0]["optionId"],reason="CONFIRMED_TARGET")


def doubt_result(command,group,status,body,*,authorized):
    from prova_percorso import uuid, fields, positive
    if not authorized:
        require(status == 403 and body.get("code") == "REFERENCE_AUTHORITY", "Dubbio senza autorità")
        return
    fields(body,"commandKey groupId version decisionRef state affected")
    require(status == 200 and body["state"] == "DECIDED" and uuid(body["decisionRef"])
            and body["commandKey"] == command["commandKey"] and body["groupId"] == command["groupId"]
            and positive(body["version"]) and body["version"] == command["expectedVersion"]+1
            and positive(body["affected"]) and body["affected"] == group["rows"],
            "Decisione fuori dal gruppo autorizzato")


DOUBT_PENDING = "D245 dubbio THS IN_ATTESA_PERMESSO_GRUPPO_1336"


def exercise_doubt(users,pilot,pairs,*,grant=None):
    """Only task 1336 can supply a scoped authority for this exact group."""
    from prova_percorso import LABEL, uuid
    from tools.collaudo.prove_access import NOBODY
    session = users.people
    base = session.public
    path = base+"/trusted-human/reference-doubts/api/"
    # The group exists now: a person without roles must not see it.
    pilot.retry(lambda: doubts_hidden(users,NOBODY))
    response = pilot.retry(lambda: doubts_page(users))
    page = response.json()
    receipt = pilot.rule_receipt
    command = doubt_command(page,receipt["ruleId"])
    group, = [g for g in page["items"] if g["groupId"] == command["groupId"]]
    ordinal = pilot.sample.header.index(LABEL)
    require(page["contract"] == "ReferenceDoubtsV1" and page["groups"] == 1 and page["nextPage"] is None
            and group["ruleVersion"] == receipt["version"] and group["ordinal"] == ordinal
            and group["rows"] == 1 and group["original"] == [pilot.sample.rows[3][ordinal]]
            and {uuid(c["label"]) for c in group["candidates"]} == {p[2] for p in pairs},
            "Dubbio THS diverso dalle corrispondenze del piano")
    for pair in pairs:
        related_pair(pilot,pair,False)
    pilot.mark("ambiguita")
    headers = {"Origin":base,response.headers["X-CSRF-Header"]:response.headers["X-CSRF-Token"]}

    def decide(body,authorized):
        reply = pilot.retry(lambda: session.send(path+"decide","POST",headers=headers,json=body,
                                                 expected=(200 if authorized else 403,)))
        doubt_result(body,group,reply.status_code,reply.json(),authorized=authorized)

    decide(command,False)
    pilot.mark("diniego_dubbio")
    if grant is None:
        pilot.mark("dubbio_sospeso")
        print(DOUBT_PENDING,flush=True)
        return
    selected = group["candidates"][0]["label"]
    with grant(users,group):
        decide(doubt_command(page,receipt["ruleId"]),True)
    fresh = pilot.retry(lambda: doubts_page(users)).json()
    require(fresh["contract"] == "ReferenceDoubtsV1" and fresh["groups"] == 0 and not fresh["items"]
            and fresh["nextPage"] is None, "Dubbio ancora aperto")
    for pair in pairs:
        if pair[2] == selected:
            related_pair(pilot,pair,True)
        else:
            args,_ = list(searches(pair))[1]
            require(not hits(related_read(pilot,args)), "Alternativa ancora collegata")
    pilot.mark("dubbio")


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
    if pilot.rule_command:
        # The recovery option has a different label. Reconcile only the saved confirmation.
        rule = uuid(pilot.rule_command["ruleId"])
        require(sum(item["ruleId"] == rule for item in page["items"]) == 1, changed)
    else:
        selected = [(item,option) for item in page["items"] for option in item["options"]
                    if option["direction"] == "OUTBOUND" and option["ordinals"] == [ordinal]
                    and not option["label"].startswith("Questa colonna rimanda a un altro elenco · ")
                    and (label is None or option["label"].startswith(label+" · "))]
        if len(selected) != 1:
            # Counts only: labels and values of the list stay out of the log.
            choices = [o for item in page["items"] for o in item["options"]]
            outbound = [o for o in choices if o["direction"] == "OUTBOUND"]
            here = [o for o in outbound if o["ordinals"] == [ordinal]]
            mapped = [o for o in here if o["label"].startswith("Questa colonna rimanda a un altro elenco · ")]
            print(f"Motivo Proposta colonne={len(page['items'])} scelte={len(choices)} uscita={len(outbound)}"
                  f" colonna={len(here)} manuali={len(mapped)} adatte={len(selected)}",flush=True)
        require(len(selected) == 1, "Prima proposta assente o ambigua")
        (item,option), = selected
        rule = uuid(item["ruleId"])
    current = dict(expectedVersion=page["expectedVersion"],revision=page["revision"],ruleId=rule)
    if not pilot.rule_command:
        selector = dict(current,optionId=uuid(option["optionId"]))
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
        # MCP always adds the generic properties of the row class, so a column without any offer may not exist.
        required["MCP"] += " generica lessico " + ("due_generiche" if "due_generiche" in observed else "senza_proprieta")
        required["A5"] += " recinto_catalogo personale riservata specifica"
    if first_features.enabled("references"):
        required["THS"] += " catalogo_relazioni senza_regole proposta anteprima_regola conferma_regola consegna riuso_regola attiva seconda_sorgente seconda_destinazione ambiguita diniego_dubbio"
        if "dubbio_sospeso" in observed:
            require("dubbio" not in observed, "Esito del dubbio contraddittorio")
            print(DOUBT_PENDING,flush=True)
        else:
            required["THS"] += " dubbio"
        if os.environ.get("OUF_REFERENCE_ORDER","source") == "source":
            required["THS"] += " attesa_chiavi saturazione ripresa_graduale"
        required["MCP"] += " andata ritorno rottura ricomposizione matrice pagine"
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
    parser.add_argument("step", choices=[*STEPS,"finestra","recuperi"])
    parser.add_argument("--name", required=True)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--initial-ca", action="store_true")
    parser.add_argument("--prepare-after", help="ID della scheda conclusa da sostituire")
    args = parser.parse_args()
    require(not args.initial_ca or args.step in ("controlla", "percorso", "sentinelle", "estensioni", "recuperi"), "Fase con CA iniziale")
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
        if args.step in ("distinta","accendi","permessi","finestra"):
            service = Laboratory(root, site, cfg, label)
            host = service.h
            host.step, host.prepare_after = args.step, args.prepare_after
            if args.step == "distinta":
                require(not any(os.path.lexists(p) for p in (services.A2,"/etc/sudoers.d/ouf-a2")),
                        "Esecutore A2 preesistente")
                with phase(1):
                    host.stage("distinta", lambda:contract.digest(host.compile(host.draft)))
                    catalog_binding(root)
                return
            host.verify_draft()
            if args.step == "finestra":
                return prova_a2.verify_window(host)
        hostnames(root,site)
        if args.step == "recuperi":
            import prova_percorso
            verified_authority(root, site, initial=args.initial_ca)
            return prova_percorso.recuperi(root, site, refresh)
        if (root/"created/d213.json").exists():
            for role in ("onboarding","semantic"):
                lettura.revoke(load(root/"created/d213.json"), role)
        if args.step == "accendi":
            service.start_window()
        elif args.step == "permessi":
            service.complete_window()
            # All client namespaces now exist. Run the same control as the boot timer.
            control = subprocess.run([root/"ouf-certificati", "controlla"], timeout=600, capture_output=True)
            for name, row in load(root/"new/tls.json")["rows"].items():
                if row["adapter"] == "internal":
                    tls_reason(transaction(root, name))
            diagnostics.check_child(control, pending=True)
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
            from tools.collaudo.report import Report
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
            def port(when):
                # The live catalogue has its own gateway: it must accept tokens before and after the key change.
                if first_features.live_catalog(site):
                    from tools.site_profile.catalogues import configuration
                    catalog_ready(root,configuration(site))
                    print("Motivo Porta dei cataloghi pronta",when,flush=True)
            port("prima del cambio di chiavi")
            src = Installed(root, bench=True)
            with rotation(src, Lab(root, site), Patience()):
                port("dopo il cambio di chiavi")
                lot, receipt = prova_percorso.run(root, site, refresh, phase,
                            lab=sys.modules[__name__] if first_features.live_catalog(site) else None)
                audit.human(report, lot)
                verify_application(root, report, src, receipt)
            audit_result(report.result())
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
    frames = traceback.extract_tb(exc.__traceback__)
    from tools.collaudo.report import Drift
    if isinstance(exc, Drift):
        reason(str(exc))
    if sys.argv[1:2] in (["percorso"], ["sentinelle"], ["estensioni"], ["recuperi"]):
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
    if sys.argv[1:2] in (["percorso"],["sentinelle"],["estensioni"], ["recuperi"]):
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
