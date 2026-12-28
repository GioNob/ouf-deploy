"""D-213 rehearsal on a dedicated, offline Linux Docker Engine (never Desktop's shared daemon)."""
import argparse
import base64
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
import zipfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from tools.module_release import bootstrap, contract, generation, instance, install_operation, supervised_gate
from tools.row_model_profiles import load, require
from tools.site_profile import access, d213, ontopia, renew
from tools.analysis_mandate_deploy import fresh
import seaweed_generation as sea
import site_access

SOCKET = "/var/run/docker.sock"
WEED = "sha256:d23a50eb6cf56dc994ddc10f43590cc9a8a22a20019cab36d4ad00c3ad3b4af2"
MODULES = d213.MODULES
STEPS = "raccogli prepara distinta accendi permessi rinnova controlla percorso spegni".split()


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

def gateway_defaults(names):
    refs = dict(delegationKeyEnv="DELEGATION_KEY", sourceRevisionOwnerKeyEnv="ONBOARDING_OWNER_KEY",
                semanticProposalOwnerKeyEnv="PROPOSAL_OWNER_KEY", semanticDiscoveryOwnerKeyEnv="DISCOVERY_OWNER_KEY",
                semanticReadOwnerKeyEnv="READ_OWNER_KEY", ingestionReadOwnerKeyEnv="INGESTION_OWNER_KEY",
                udpReadOwnerKeyEnv="UDP_OWNER_KEY", gatewayOperationalOwnerKeyEnv="GATEWAY_SUMMARY_KEY",
                ingestionOperationalOwnerKeyEnv="INGESTION_SUMMARY_KEY", analysisStartKeyEnv="ANALYSIS_START_KEY")
    values = {"gateway."+name:value for name,value in refs.items()}
    values.update({"revision":"1", "gateway.sourceApi.readTimeoutSeconds":25,
                   "services.bindings.ouf-source-api-adapter":"non-configurato.invalid",
                   "services.ports.ouf-source-api-adapter":8443,
                   "gateway.sourceApi.fetchScope":"ouf.source.api.fetch",
                   "gateway.sourceApi.onboardingReceiptKeyEnv":refs["sourceRevisionOwnerKeyEnv"]})
    for name in names:
        if name.startswith("gateway.rateLimits.") and ".openData." not in name:
            defaults = dict(count=2000, timeWindowSeconds=60, key="remote_addr")
            field = name.rsplit(".",1)[-1]
            if field in defaults:
                values[name] = defaults[field]
    return {k:v for k,v in values.items() if k in names}


def template():
    modules = {}
    memory = dict(onboarding=1536, udp=1536, ingestion=1024, semantic=3072, mcp=384)
    for name in MODULES:
        fields = contract.MCP_CI_COORDINATES+("transportSha256",) if name=="mcp" else contract.CI_COORDINATES+("artifactPrefix",)
        ci = dict.fromkeys(fields)
        modules[name] = dict(ci=ci,memoryMiB=memory[name])
        if name=="mcp":
            ci["publisherFormat"]="acquisition-mcp"
            modules[name]["evidenceSha256"]=None
        else:
            ci["manifestSchema"]=f"ouf.{name}-tested-image.v1"
    modules["semantic"]["ci"]["artifactPrefix"]="semantic-registry-governed-image"
    gateway = dict(ci=dict.fromkeys(("repository","workflow","pullRequest","runId","runAttempt","artifactId",
                                    "sourceCommit","zipSha256")), values={})
    gateway["ci"]["repository"]="GioNob/ouf-api-gateway"
    sources = {k:"/lab/"+v for k,v in dict(onboarding="wt-580b",mcp="wt-675",gateway="wt-629",
                                           ingestion="wt-663",semantic="wt-641",udp="wt-601").items()}
    return dict(modules=modules,gateway=gateway,sources=sources,snapshot="/lab/snapshot",
                postgres=None,apisix=None,m8=None,keycloak=None,subnet="172.29.232.0/24")


def sql_directories(cfg):
    sources = cfg["sources"]
    result = {}
    for name in MODULES:
        if name=="mcp":
            result[name] = sources[name]+"/internal/adapter/postgres/migrations"
        else:
            db = sources[name]+"/src/main/resources/db/"
            result[name] = [db+"migration"] + ([db+"lot"] if name=="udp" else [])
    return result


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


def put(path, data, gid=0, mode=None):
    if path.exists():
        require(not path.is_symlink() and path.read_bytes() == data, "Materiale cambiato " + path.name)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(data)
        out.flush()
        if os.name == "posix":
            os.fchown(out.fileno(), 0, gid)
            os.fchmod(out.fileno(), mode or (0o440 if gid else 0o600))
        os.fsync(out.fileno())
    os.replace(out.name, path)


def save(path, value):
    put(path, json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def copy_pin(source, dest, pin):
    require(contract.matches(contract.SHA, pin) and not source.is_symlink(), "SHA-256 " + source.name)
    if dest.exists():
        require(ontopia.file_hash(dest) == pin, "Archivio cambiato " + dest.name)
        return
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        target = Path(tmp)/"zip"
        with source.open("rb") as src, target.open("xb") as out:
            require(contract.checksum(src, out) == pin, "Impronta " + source.name)
        target.rename(dest)


def run(*args, data=None, timeout=180, env=None, stdin=None, cwd=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=timeout, env=env, stdin=stdin, cwd=cwd)
    if result.returncode:
        if Path(args[0]).name in ("git","openssl","keytool","mount","java") or cwd:
            raise ValueError(f"{Path(args[0]).name} {args[1]} - verificare input e prerequisiti")
        if len(args)>2 and args[2] == HERE/"test_postgres_generation.py" and b"AssertionError" in result.stderr:
            raise ValueError("Prova PostgreSQL, asserzione fallita")
        print("Attesa", Path(args[0]).name, args[1], result.returncode, flush=True)
        raise TimeoutError
    return result.stdout.decode().strip()


def docker(*args, **kw):
    return run("/usr/bin/docker", "--host", "unix://" + SOCKET, *args, **kw)


def weed_image():
    lock = load(REPO/"releases/seaweedfs-452-generation33-candidate-lock-20261104.json")
    # Docker classic, OCI and the historical daemon can show different IDs for this archive.
    images = set(docker("image", "ls", "-aq", "--no-trunc").splitlines())
    for ident in (WEED, lock["image"]["configDigest"], lock["image"]["manifestDigest"]):
        if ident in images:
            return ident
    raise ValueError("SeaweedFS ID")


def expect(result, status):
    if result["status"] == "RETRY" or (result["status"] == "HELD" and
            generation.transient(contract.Held(result.get("reason", "")))):
        raise TimeoutError(str(result.get("reason", "")))
    require(result["status"] == status, str(result.get("reason", result["status"])))
    return result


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
    inbox = root/"new/inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    rows = cfg["modules"]
    require(rows.keys() == MODULES.keys(), "Servono cinque moduli")
    require(all(type(row["memoryMiB"]) is int and row["memoryMiB"] > 64 for row in rows.values()), "Memoria")
    print("Limiti contenitori MiB", 6144+sum(row["memoryMiB"] for row in rows.values()))
    for name, row in {**rows, "gateway": cfg["gateway"]}.items():
        ci = row["ci"]
        pin = ci["zipSha256"]
        require(contract.matches(contract.SHA, pin), name)
        dest = inbox/(pin+".zip")
        copy_pin(source/(name+".zip"), dest, pin)
        print(name, ci["sourceCommit"], pin, flush=True)
        if name == "gateway":
            with zipfile.ZipFile(dest) as z:
                require(z.getinfo("bundle.json").file_size <= 64 << 20, "Dimensione Gateway")
                bundle = json.loads(z.read("bundle.json"))
                require(bundle["sourceCommit"] == ci["sourceCommit"], "Commit Gateway")
                names = {p["name"] for p in bundle["placeholders"]}
                require("gateway.managedUploadMediaTypes" not in names or
                        "gateway.managedUploadMediaTypes" in row["values"], "Manca gateway.managedUploadMediaTypes")
            continue
        d213._package(dict(module=name, ci=ci), name)
        with tempfile.TemporaryFile() as archive:
            facts = contract.package(dict(ci=ci, inbox=str(inbox)), archive,
                                     migrations_field="flywayMigrations" if name == "semantic" else None)
            jar = MODULES[name][-1]
            if jar:
                loc = "classpath:db/migration" + (",classpath:db/lot" if name == "udp" else "")
                history = d213.java_rows(archive, jar, loc, facts.get("migrations"))
                save(root/(name+"-history.json"), history)
                if name == "semantic":
                    save(root/"migrations.json", facts["migrations"])
            else:
                pin = row["evidenceSha256"]
                require(contract.matches(contract.SHA, pin), name)
                copy_pin(source/"evidence.zip", inbox/(pin+".zip"), pin)
                with tempfile.TemporaryDirectory(dir=root) as tmp:
                    d213.evidence_sql(row, facts, inbox, Path(tmp))
    for role in (*MODULES, "gateway"):
        checkout = Path(cfg["sources"][role])
        require(run("git", "-C", checkout, "rev-parse", "HEAD") ==
                (cfg["gateway"] if role == "gateway" else rows[role])["ci"]["sourceCommit"], "Checkout " + role)
        require(not run("git", "-C", checkout, "status", "--porcelain", "--untracked-files=no"), "Checkout modificato")
    matrix = load(Path(cfg["sources"]["gateway"])/"contracts/ouf.codelist-exchange.v1/routes.json")
    save(inbox/(contract.digest(matrix)+".json"), matrix)
    save(root/"policy.json", load(source/"policy.json"))
    save(root/"lock.json", cfg)


def key(path, gid=0, binary=False):
    if not path.exists():
        put(path, secrets.token_bytes(32) if binary else secrets.token_hex(32).encode(), gid)
    return path.read_bytes()


def certificate_inputs(site, pg_uid):
    from tools.cert_autorenew.identity import pin
    a = site["access"]
    roles = (*MODULES, "authorization", "gateway", "m8")
    a["pins"] = {role: pin(f"spiffe://{a['installationId']}/ouf/{role}") for role in roles}
    specs = a["certificates"] = {role: dict(chain=site["root"]+"/ca.pem")
                                 for role in (*roles, "iam", "public", "postgres")}
    specs["postgres"]["uid"] = pg_uid
    for role, uid in (("gateway", 636), ("public", 636), ("iam", 1000)):
        specs[role].update(uid=uid, certificate=f"{site['root']}/{role}/{role}.pem")


def certificates(root, site, pg_uid):
    base = root/"new"
    pki = root/"pki"
    certificate_inputs(site, pg_uid)
    if not pki.exists():
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            work = Path(tmp)/"pki"
            work.mkdir(mode=0o700)
            ca = work/"ca.pem"
            run("openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:3072", "-days", "365",
                "-subj", "/CN="+root.name, "-addext", "basicConstraints=critical,CA:TRUE",
                "-keyout", work/"ca.key", "-out", ca)
            run("keytool", "-importcert", "-noprompt", "-alias", "lab", "-file", ca, "-storepass", "changeit",
                "-storetype", "PKCS12", "-keystore", work/"truststore")
            work.rename(pki)
    for name in ("ca.pem", "truststore"):
        data = (pki/name).read_bytes()
        put(base/name, data, mode=0o444)
        put(base/"inbox"/name, data)
        site["files"][name] = d213.sha(data)
    key(base/"fingerprint", binary=True)
    (base/"clients").mkdir(exist_ok=True)
    for role in site["access"]["clients"]:
        key(base/"clients"/role)
        (base/"clients"/role).chmod(0o400)
    for dest, role, owner in (("mcp-client","mcp","mcp"), ("onboarding-private-value","ths","onboarding")):
        put(base/dest, (base/"clients"/role).read_bytes(), MODULES[owner][0])
    key(base/"mcp-fingerprint", MODULES["mcp"][0])
    if not (base/"udp-private-value").exists():
        put(base/"udp-private-value", base64.b64encode(secrets.token_bytes(32)), MODULES["udp"][0])


def network(name, subnet, label):
    if not docker("network", "ls", "-q", "--filter", "name=^"+name+"$"):
        docker("network", "create", "--internal", "--label", label, "--subnet", subnet, name)
    net, = json.loads(docker("network", "inspect", name))
    require(net["Internal"] and net["Labels"].get("ouf.lab") == label.split("=")[1]
            and net["IPAM"]["Config"][0]["Subnet"] == subnet, "Rete estranea")
    return net["Id"]


def container(label, name, args, start=True):
    ids = docker("ps", "-aq", "--no-trunc", "--filter", "name=^/"+name+"$", "--filter", "label="+label)
    if not ids:
        ids = docker("create", "--pull=never", "--label", label, "--name", name, *args)
    require(contract.matches(contract.SHA, ids), "Identità " + name)
    if start and docker("inspect", "-f", "{{.State.Running}}", ids) != "true":
        docker("start", ids)
    return ids


def schema_proof(root, cfg):
    inbox = root/"new/inbox"
    row = cfg["modules"]["mcp"]
    save(inbox/"proof-input.json", dict(modules=dict(mcp=row)))
    path = root/"schema.json"
    if not path.exists():
        env = dict(os.environ, OUF_D213_SITE=str(inbox/"proof-input.json"),
                   OUF_SQL_DIRECTORIES=json.dumps(sql_directories(cfg)), POSTGIS_IMAGE=cfg["postgres"])
        out = run(sys.executable, "-B", HERE/"test_postgres_generation.py",
                  "SeparatePostgres.test_real_migrations", env=env, timeout=1200)
        match = re.search(r"MCP schemaProofSha256 ([0-9a-f]{64})", out)
        require(match, "Prova PostgreSQL assente o saltata")
        save(path, match[1])
    return load(path)


def prepare(root, cfg, label):
    base, old = root/"new", root/"old"
    old.mkdir(exist_ok=True)
    (base/"journal").mkdir(exist_ok=True)
    prefix = root.name
    subnet = ipaddress.IPv4Network(cfg.get("subnet", "172.29.232.0/24"))
    require(subnet.is_private and subnet.prefixlen == 24, "Rete privata /24")
    ip = lambda i: str(subnet[i])
    pg = cfg["postgres"]
    weed = cfg.get("weed", WEED)
    if "weed" in cfg:
        require(weed == weed_image(), "SeaweedFS")
    for image in (pg, weed, cfg["keycloak"], cfg["apisix"], cfg["m8"]):
        require(contract.matches(contract.IMAGE, image) and
                docker("image", "inspect", "-f", "{{.Id}}", image) == image, "Immagine locale")
    proof = schema_proof(root, cfg)
    net = network(prefix, str(subnet), label)
    prior = prefix+"-old"
    oldnet, = (n for n in subnet.supernet().subnets() if n != subnet)
    network(prior, str(oldnet), label)
    volume = prior+"-data"
    if not docker("volume","ls","-q","--filter","name=^"+volume+"$"):
        docker("volume", "create", "--label", label, volume)
    require(docker("volume", "inspect", "-f", '{{index .Labels "ouf.lab"}}', volume) == label.split("=")[1],
            "Volume estraneo")
    cid = container(label, prior+"-pg", ["--network", prior, "--memory", "512m", "--user", "postgres",
        "--mount", "type=volume,src="+volume+",dst=/var/lib/postgresql/data",
        "--entrypoint", "sh", pg, "-ec", 'd=/var/lib/postgresql/data/origin; '
        'if [ ! -f "$d/PG_VERSION" ]; then initdb -D "$d" --auth-local=peer --auth-host=reject; fi; '
        'exec postgres -D "$d" -c listen_addresses='])
    if docker("inspect", "-f", "{{.Image}}", cid) != pg:
        raise ValueError("Origine diversa")
    docker("exec", cid, "pg_isready", "-U", "postgres")
    # Seed only our disposable fixture, before freezing its identity.
    for role in MODULES:
        run(*instance.local(dict(dockerSocket=SOCKET),cid), "-d", "postgres", data=(
            f"SELECT 'CREATE DATABASE old_{role} TEMPLATE template0' WHERE NOT EXISTS "
            f"(SELECT FROM pg_database WHERE datname='old_{role}') \\gexec\n").encode())
    origin = dict(sourceCid=cid, sourceSystem=instance.system_id(dict(dockerSocket=SOCKET), cid),
                  image=pg, volume=volume, networkId=net, paths=[str(old)], modules={})
    site = dict(root=str(base), dockerSocket=SOCKET, nsenter="/usr/bin/nsenter", files={}, origin=origin,
                observer="lab_reader", attempts=120, modules={}, secrets=list(d213.ACCESS_SECRETS),
                domain="api."+prefix+".test", realm="lab", tenant="lab", audience="ouf-api", gatewayPort=443,
                iamHost="iam."+prefix+".test", iamPort=8443, client="ouf-mcp-server",
                postgres=dict(container=prefix+"-pg", network=prefix, subnet=str(subnet), volume=prefix+"-data",
                              memoryMiB=2048, sharedBuffersMiB=512, maxConnections=100))
    before = sea.fixture(old, "previous", ip(60), weed, {}, {})
    storage = sea.fixture(base, prefix, ip(61), weed, {}, sea.inventory(before))
    storage["previous"]["paths"] = [str(old)]
    storage["modules"] = {k:v[0] for k,v in MODULES.items()}
    renewal = storage["renewal"]
    renewal.update(network=prefix, leafDays=90, leafThresholdDays=30, caThresholdDays=120)
    for i, (name, row) in enumerate(cfg["modules"].items(), 1):
        previous = prior+"-"+name
        oldip = ip(10+i) if name == "semantic" else str(oldnet[10+i])
        # Inert reservations, no application entrypoint, no connection to the previous PG.
        identity = container(label, previous, ["--network", prefix if name=="semantic" else prior,
                             "--ip", oldip, "--memory", "128m",
                             "--entrypoint", "/bin/false", pg], start=False)
        oldrow = dict(container=previous, ip=oldip, database="old_"+name, imageId=pg,
                      configSha256=contract.digest([identity, prior]), historySha256=contract.digest([]))
        origin["modules"][name] = oldrow
        m = site["modules"][name] = dict(row, database="new_"+name, role="app_"+name,
                container=prefix+"-"+name, ip=ip(20+i), port=8080, tmpMiB=64)
        if name == "mcp":
            m["schemaProofSha256"] = proof
        else:
            m["maxRamPercentage"] = 75
        if name == "semantic":
            m.update(container=previous, ip=oldip)
            site["semanticR3"] = dict(originalCid=identity, queueRole="queue_reader", rowRoles=False,
                networks={prefix:dict(ipv4=oldip, aliases=[previous])}, targetSha256=contract.digest(m),
                predecessorMigrations=load(root/"migrations.json")[:1])
        if name in sea.g.ROLES:
            p = dict(ci=row["ci"], inbox=str(base/"inbox"), dockerSocket=SOCKET)
            with tempfile.TemporaryFile() as archive:
                facts = contract.package(p, archive)
                archive.seek(0)
                instance.Docker(p).load(archive, facts)
            with tempfile.TemporaryDirectory(dir=root) as work:
                jdk = sea.jdk_profile(row["ci"]["imageId"], "/opt/java/openjdk", Path(work))
            renewal["clients"][name].update(jdk, name=m["container"], uid=MODULES[name][0],
                application={"udp":"UdpApplication","onboarding":"OnboardingApplication"}[name])
    clients = {k:"ouf-"+k for k in (*access.CSV, "semantic")}
    clients.update(mcp=site["client"], human="ouf-chatbot", identity="ouf-identita", ths="ouf-authorization-ths")
    data = load(REPO/"profiles/row-model/open-data-settings.example.json")["openData"]
    data.update(tenant=site["tenant"], publicOrigin="https://"+site["domain"], stableRowIds=True, includeTerritorial=True)
    data["switches"] = dict.fromkeys(data["switches"], True)
    if not (root/"date").exists():
        save(root/"date", datetime.now(timezone.utc).isoformat())
    start = datetime.fromisoformat(load(root/"date"))
    stamp = lambda days: (start+timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    matrix = load(Path(cfg["sources"]["gateway"])/"contracts/ouf.codelist-exchange.v1/routes.json")
    a = site["access"] = dict(storage=storage, clients=clients, privateHost="private."+prefix+".test",
        exchangeHost="exchange."+prefix+".test", privatePort=8443, m8Ip=ip(41), m8Port=9443,
        m8Host="batch."+prefix+".test", statePort=8444, timeoutSeconds=3, installationId=prefix,
        eligibleFrom=stamp(-1), policyUntil=stamp(90), schemaVersion="s1", policyVersion="p1",
        control=dict(container=prefix+"-control", port=8081), openData=data, reviewOffice="data",
        operatorRole="operator", owner="office", renewSeconds=45, iamKind="keycloak-ouf",
        humanScopes=["mcp.connect"], m8Uid=11234, storeSourceSha256=access.STORE_SOURCE,
        codeRoot=code_root(root).as_posix(), exchangeSha256=contract.digest(matrix), gateway=cfg["gateway"])
    site["authorization"] = dict(roles=dict(titolare="csv", openData="csv", vocabolari="esperto",
                                amministratore="admin-lab", lettore="lettore", scadenza="scadenza"))
    urls = access.origins(site)
    a["observation"] = dict(issuer=urls["issuer"], facts={"client/"+clients["human"]+"/flow":"authorization_code"})
    certificates(root, site, int(docker("exec", cid, "id", "-u", "postgres")))
    previous = access.gateway_values(site, urls, access._open_data_projection(access.open_data_settings(data)))
    with zipfile.ZipFile(base/"inbox"/(a["gateway"]["ci"]["zipSha256"]+".zip")) as archive:
        placeholders = {r["name"] for r in json.loads(archive.read("bundle.json"))["placeholders"]}
    values = gateway_defaults(placeholders) | a["gateway"]["values"]
    missing = placeholders - previous.keys() - values.keys()
    require(not missing, "Gateway, completare values " + ", ".join(sorted(missing)))
    a["gateway"] = dict(a["gateway"], values=values)
    for service, role in access.SERVICES.items():
        if role in MODULES:
            previous["services.bindings."+service] = origin["modules"][role]["container"]
    previous.pop("gateway.publicMcpChallenge")
    a["previousGateway"] = dict(ci=cfg["gateway"]["ci"], values=values | previous)
    mirror = ontopia.stage(Path(cfg["snapshot"]).resolve(), base, load(root/"policy.json"))
    for path in [mirror, *mirror.rglob("*")]:
        os.chown(path, 0, MODULES["semantic"][0])
        path.chmod(0o550 if path.is_dir() else 0o440)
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
    return out


def install_tls(root, draft):
    """Only for the disposable runner. Leave any unrelated installation untouched."""
    files = load(draft/"d213.json")["access"]["files"]
    def approved(name):
        data = (draft/name).read_bytes()
        require(d213.sha(data) == files[name], "File TLS diverso dalla distinta")
        return data

    put(root/"new/tls.json", approved("tls.json"))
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
    for name in ("ouf-certificati@.service", "ouf-tls@.service", "ouf-prova-tls@.service",
                 "ouf-autorita.service", "ouf-fiducia.service", "ouf-certificati.service",
                 "ouf-certificati.timer", "ouf-certificati-storage.service", "ouf-r3-cert-renewal.service"):
        require(not any((Path(p)/name).exists() for p in ("/etc/systemd/system", "/usr/lib/systemd/system")),
                "Unità già installata")
        data = approved(name).replace(f"/etc/ouf/{root.name}/issuer.key".encode(), os.fsencode(root/"pki/ca.key"))
        data = data.replace(f"ReadWritePaths=/etc/ouf/{root.name} ".encode(),
                            b"ReadWritePaths="+os.fsencode(root/"pki")+b" ")
        data = data.replace(f"-/etc/ouf/{root.name} ".encode(), b"-"+os.fsencode(root/"pki")+b" ")
        if name == "ouf-certificati.timer":
            data = data.replace(b"OnBootSec=1min", b"OnActiveSec=1s\nOnUnitInactiveSec=15s")
        elif name in ("ouf-certificati.service", "ouf-certificati-storage.service", "ouf-r3-cert-renewal.service"):
            # Only the disposable lab substitutes a clock. Keep all three real entry points.
            prefix = b"ExecStart=/usr/bin/python3 -I -B "
            require(data.count(prefix) == 1, "Comando timer")
            data = data.replace(prefix, prefix+os.fsencode(root/"clock.py")+b" ")
        put(Path("/run/systemd/system")/name, data, mode=0o644)
    run("systemctl", "daemon-reload")


def transaction(root, role):
    path = Path("/var/lib")/("ouf-"+root.name+"-tls")/"giornale.json"
    return json.loads(path.read_bytes())["items"].get(role, {}) if path.exists() else {}


def certificate_command(root, role, *options):
    result = subprocess.run([root/"ouf-certificati", "rinnova", "--riga", role, *options],
                            timeout=3600 if role == "ca" else 600, capture_output=True)
    # The global expiry view includes R3 and policy observations absent from this lab.
    # Only the named transaction and its freshly verified DER can attest success.
    if result.returncode:
        for line in result.stdout.decode("utf-8", "replace").splitlines()[-4:]:
            reason(line)
    require(result.returncode in (0, 75), "Comando certificati")
    return transaction(root, role)


def initial(root, role, directory):
    from tools.cert_autorenew import identity, manager
    row = load(root/"new/tls.json")["rows"][role]
    leaf, keyfile = (Path(f["path"]) for f in row["files"])
    require(leaf.parent == directory, "Destinazione TLS")
    tx = transaction(root, role)
    if tx.get("phase") not in (manager.LIVE, manager.DONE):
        tx = certificate_command(root, role, "--iniziale")
    if tx.get("phase") not in (manager.LIVE, manager.DONE):
        raise TimeoutError("Prima emissione "+role)
    require(tx["initial"] and identity.validate(row, leaf, keyfile) == tx["new"], "Prima emissione")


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
            raise TimeoutError
        if role not in log:
            require(tx["initial"] and tx["result"] == "RINNOVATO", "Verifica iniziale")
    print("TLS iniziali verificati", flush=True)

    def change(role, rollback=False):
        name = "ritorno" if rollback else role
        row = rows[role]
        leaf = Path(row["certificate"])
        if name not in log:
            log[name] = dict(before=identity.fingerprint(leaf), done=False, seconds=0)
            adapters.save(progress, log)
        entry = log[name]
        if entry["done"]:
            return
        tx = transaction(root, role)
        def completed():
            return (tx.get("phase") == manager.DONE and tx.get("old") == entry["before"]
                    and tx["result"] == ("RITORNO" if rollback else "RINNOVATO"))
        if not completed():
            print("TLS avvio", name, flush=True)
            with measure(table, role, entry):
                tx = certificate_command(root, role)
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
    # Fail one actual invocation, only in this command's private mount namespace.
    if not log.get("ritorno", {}).get("done"):
        fail_once(root)
        change("postgres", True)
    require((root/"injected").is_dir(), "Guasto non esercitato")
    print("TLS ritorno verificato", flush=True)


def rotate_authority(root):
    """Only timer invocations of controlla may start, advance or finish these transactions."""
    from tools.cert_autorenew import adapters, authority, identity, manager, runtime
    table = load(root/"new/tls.json")
    inv, rows = table["inventory"], table["rows"]
    require(inv["generation"] == root.name and Path(inv["root"]) == root/"new", "Generazione TLS inattesa")
    timer = "ouf-certificati.timer"
    owners = {"storage": "storage-ca", "r3-provider": "r3-ca"}
    paths = {k: Path(rows[v]["files"][0]["path"]) for k,v in owners.items()}
    baseline, observed = root/"authority-start.json", root/"overlap-observed.json"
    if not baseline.exists():
        print("Copertura limitata: il laboratorio prepara soltanto lo specchio. "
              "Non prepara i due provider R3 né la sonda locale dei moduli. "
              "Il cambio delle tre autorità richiede queste componenti esterne.", flush=True)
        for provider in ("ouf-semantic-provider-v2", "ouf-semantic-southbound-v2"):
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
    delegated = {k:transaction(root, k) for k in owners}
    def complete(phase):
        return all(t.get("phase") == manager.DONE and t.get("caPhase") == phase and
                   t.get("force") is False and t.get("renewCA") is False for t in delegated.values())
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
    print("Cambio delle tre autorità verificato", flush=True)


def verified_delegates(root, table):
    from tools.cert_autorenew import manager
    after = load(root/"overlap-observed.json")
    for role, issuer in (("storage", "storage-ca"), ("r3-provider", "r3-ca")):
        tx = transaction(root, role)
        ca = Path(table["rows"][issuer]["files"][0]["path"])
        require(tx.get("phase") == manager.DONE and tx.get("caPhase") == "finished"
                and d213.sha(ca.read_bytes()) == after[role], "Ritiro delegato non verificato")


def fail_once(root):
    target = Path("/usr/libexec/ouf/prova-tls-onboarding")
    wrapper, original = root/"fail-once", root/"real"/target.name
    original.parent.mkdir(exist_ok=True)
    put(original, target.read_bytes(), mode=0o700)
    # Exercise an explicit rejection. A lost reply must instead leave delivery pending.
    put(wrapper, f"""#!/bin/sh
set -eu
if [ "$1" = postgres ] && [ ! -d {root}/injected ]; then
    {original} "$@" >/dev/null
    mkdir {root}/injected
    printf '{{"challenge":"%s","status":"rejected"}}\\n' "$2"
    exit 0
fi
exec {original} "$@"
""".encode(), mode=0o700)
    run("mount", "--bind", wrapper, target)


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
        return generate(root, cfg, "created", instanceReceipt=peer, bootstrapReceipts=receipts)


def mount(path, target):
    return ["--mount", f"type=bind,src={path},dst={target},readonly"]


def addresses(site):
    a = site["access"]
    subnet = ipaddress.ip_network(site["postgres"]["subnet"])
    return {site["iamHost"]:str(subnet[40]), site["domain"]:str(subnet[42]), a["privateHost"]:str(subnet[43]),
            a["exchangeHost"]:str(subnet[43]), a["m8Host"]:a["m8Ip"]}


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
    put(folder/"lab-realm.json", json.dumps(doc, sort_keys=True).encode(), 1000)
    os.chown(folder, 0, 1000)
    folder.chmod(0o750)
    env = root/"iam.env"
    put(env, b"KC_BOOTSTRAP_ADMIN_USERNAME=lab\nKC_BOOTSTRAP_ADMIN_PASSWORD="+key(base/"master")+b"\n")
    hostname = site["iamHost"]
    container(label, root.name+"-iam", ["--memory","1536m","--network",root.name,"--ip",addresses(site)[hostname],
        "--network-alias",hostname,"--group-add","1000","--env-file",str(env),*mount(folder,"/lab"),
        *mount(folder/"lab-realm.json","/opt/keycloak/data/import/lab-realm.json"),
        cfg["keycloak"],"start","--import-realm","--hostname","https://"+hostname+":"+str(site["iamPort"]),
        "--https-certificate-file=/lab/iam.pem","--https-certificate-key-file=/lab/iam.key","--http-enabled=false"])
    lab = Lab(root, site)
    keys = lab.send(lab.issuer+"/protocol/openid-connect/certs").json()["keys"]
    rsa, = [k for k in keys if k["alg"] == "RS256" and k["use"] == "sig"]
    issuer = run("openssl","x509","-inform","DER","-pubkey","-noout",data=base64.b64decode(rsa["x5c"][0]))
    put(root/"issuer.pem", (issuer+"\n").encode())
    lab.iam_state(load(out/"authorization.json"))


def refresh(out):
    files = load(out/"d213.json")["access"]["files"]
    for path in sorted(out.glob("tokens-*.json")):
        print("Token",path.stem,flush=True)
        result = renew.main(path, files[path.name])
        if result == 75:
            raise TimeoutError
        require(result == 0, path.name)


def provision(root, site, cfg, out):
    base = root/"new"
    storage = load(out/"storage.json")
    expect(sea.g.run(storage), "READY")
    m8 = load(out/"m8-init.json")
    fresh.provision(m8, Path(cfg["sources"]["gateway"]))
    folder = Path(m8["root"])/"config"
    tls(root, folder, m8["uid"], "m8")
    put(folder/"m8.json", (out/"m8.json").read_bytes(), m8["uid"])
    for role, (uid,*_) in MODULES.items():
        dest = Path(storage["root"])/storage["spaces"][role+".config"]["name"]
        tls(root, dest, uid, role, *(["authorization"] if role == "onboarding" else []))
        if role != "mcp":
            name = role+".properties"
            put(base/name, (out/name).read_bytes(), uid)
        if role in ("onboarding","udp","ingestion"):
            key(dest/"owner", uid)
        if role == "onboarding":
            put(base/"rotte.json", (out/"rotte.json").read_bytes(), uid)
            put(dest/"issuer.pem", (root/"issuer.pem").read_bytes(), uid)
            put(dest/"identity", (base/"clients/identity").read_bytes(), uid)
            key(dest/"cursors", uid)
        if role == "semantic":
            for name in ("semanticReadKey","semanticDiscoveryKey"):
                put(dest/name, (folder/name).read_bytes(), uid)
            for name in ("catalogo.json","rilascio.json"):
                put(base/name, (out/name).read_bytes(), uid)
            key(base/"csv-semantic", uid, binary=True)
            key(base/"semantic-proposal", uid)
            put(base/"client-semantic", (base/"clients/semantic").read_bytes(), uid)
    (base/"sql").mkdir(exist_ok=True)
    for file in (out/"sql").glob("*.sql"):
        put(base/"sql"/file.name, file.read_bytes())
    refresh(out)


def gateway(root, site, cfg, out, label):
    """729: replace this local APISIX adapter with promotion of gateway.json and its inverse."""
    import yaml
    a = site["access"]
    base = root/"new"
    storage = a["storage"]
    folder = Path(load(out/"m8-init.json")["root"])/"config"
    def owner(role):
        return Path(storage["root"])/storage["spaces"][role+".config"]["name"]/"owner"
    keys = dict(OIDC_SECRET=base/"clients/gateway", DELEGATION_KEY=key_path(root,"delegation"),
                ONBOARDING_OWNER_KEY=owner("onboarding"), INGESTION_OWNER_KEY=owner("ingestion"),
                UDP_OWNER_KEY=owner("udp"), PROPOSAL_OWNER_KEY=base/"semantic-proposal",
                READ_OWNER_KEY=folder/"semanticReadKey", DISCOVERY_OWNER_KEY=folder/"semanticDiscoveryKey",
                ANALYSIS_START_KEY=folder/"startKey", GATEWAY_SUMMARY_KEY=key_path(root,"gateway-summary"),
                INGESTION_SUMMARY_KEY=key_path(root,"ingestion-summary"))
    env = root/"gateway.env"
    put(env, "".join(k+"="+v.read_text()+"\n" for k,v in keys.items()).encode())
    routes = load(out/"gateway.json")["resources"]
    for role, names in (("gateway",[a["privateHost"],a["exchangeHost"]]), ("public",[site["domain"]])):
        private = role == "gateway"
        rows = [dict(r["body"], id=r["id"]) for r in routes if r["kind"] == "routes"
                and r["body"].get("host",site["domain"]) in names]
        require(rows, "Rotte "+role)
        folder = base/role
        folder.mkdir(exist_ok=True)
        # APISIX runs unprivileged. Give just this container access to its own files.
        os.chown(folder, 0, 636)
        folder.chmod(0o750)
        tls(root, folder, 636, role)
        cert = dict(id=role, snis=names, cert=(folder/(role+".pem")).read_text(),
                    key=(folder/(role+".key")).read_text())
        if private:
            cert["client"] = dict(ca=(folder/"ca.pem").read_text(), depth=2)
        upstream = "/lab" if private else "/upstream"
        snippet = ("proxy_ssl_trusted_certificate /lab/ca.pem;\nproxy_ssl_verify on;\n"
                   "proxy_ssl_name $upstream_host;\nproxy_ssl_server_name on;\n"
                   f"proxy_ssl_certificate {upstream}/gateway.pem;\nproxy_ssl_certificate_key {upstream}/gateway.key;\n"
                   "set $ouf_source_api_tls_verified 1;\nlua_check_client_abort on;")
        config = dict(apisix=dict(node_listen=[9080], enable_admin=False, dns_resolver_valid=5,
            ssl=dict(enable=True, ssl_trusted_certificate="/lab/ca.pem",
                     listen=[dict(port=a["privatePort"] if private else site["gatewayPort"])])),
            plugins=sorted({plugin for row in rows for plugin in row.get("plugins",{})}), stream_plugins=[],
            deployment=dict(role="data_plane", role_data_plane=dict(config_provider="yaml")),
            nginx_config=dict(worker_processes=1, envs=list(keys),
                http_configuration_snippet="lua_shared_dict ouf_open_data 2m;",
                http_server_location_configuration_snippet=snippet))
        put(folder/"config.yaml", yaml.safe_dump(config).encode(), 636)
        put(folder/"apisix.yaml", (yaml.safe_dump(dict(routes=rows,ssls=[cert]))+"#END\n").encode(), 636)
        container(label, root.name+"-"+role, ["--network",root.name,"--memory","384m","--ip",addresses(site)[names[0]],
            *(arg for name in names for arg in ("--network-alias",name)),*mount(folder,"/lab"),
            *([] if private else mount(base/"gateway","/upstream")),
            "--group-add","636","--env-file",str(env),"--env","APISIX_STAND_ALONE=true","--entrypoint","/bin/sh",cfg["apisix"],
            "-ec","cp /lab/*.yaml /usr/local/apisix/conf/; exec /docker-entrypoint.sh docker-start"])


def key_path(root, name):
    key(root/name)
    return root/name


def start_m8(root, site, cfg, out, label):
    init = load(out/"m8-init.json")
    uid = init["uid"]
    a = site["access"]
    container(label, root.name+"-m8", ["--network",root.name,"--memory","256m","--ip",a["m8Ip"],
        "--network-alias",a["m8Host"],"--user",f"{uid}:{uid}","--cap-drop=ALL","--read-only",
        *mount(Path(init["root"])/"config","/config"),"--mount","type=bind,src="+init["root"]+"/state,dst=/state",
        "--env","OUF_ANALYSIS_BATCH_PROFILE=/config/m8.json",cfg["m8"],"analysis-batch"])


def semantic(root, site, out, label):
    """Lab first boot only. 729 replaces this adapter with signed semantic-a2-cutover."""
    p = load(out/"semantic.json")
    batch = load(out/"d213.json")
    require(batch["status"] == "CREATED", "Ricevute mancanti")
    origin = site["origin"]
    generation.approved_target(p, dict(database=origin["modules"]["semantic"]["database"],
        postgresCid=origin["sourceCid"], system=origin["sourceSystem"]))
    with tempfile.TemporaryFile() as archive:
        facts = contract.package(p, archive, migrations_field="flywayMigrations")
        archive.seek(0)
        instance.Docker(p).load(archive, facts)
    base = root/"new"
    env = generation.environment(p)
    env["JDK_JAVA_OPTIONS"] = access.java_truststore("/trust/cacerts")
    put(root/"semantic.env", "".join(k+"="+v+"\n" for k,v in env.items()).encode())
    mounts = dict(batch["ontopia"]["readOnly"])
    mounts.update({"ca.pem":"/home/ouf/.postgresql/root.crt","truststore":"/trust/cacerts"})
    for member in ("csv-semantic","client-semantic","semantic-proposal"):
        mounts[member] = "/private/"+member
    for b in sea.g.bindings(site["access"]["storage"], Path(site["access"]["storage"]["root"]))["semantic"]:
        mounts[b["source"]] = b["target"]
    # Preserve the inert reservation by CID. Never rename a candidate on resume.
    old = site["semanticR3"]["originalCid"]
    if docker("inspect","-f",'{{index .Config.Labels "ouf.lab"}}',old) != label.split("=")[1]:
        raise ValueError("Origine Semantic estranea")
    if docker("inspect","-f","{{.Name}}",old) == "/"+p["container"]:
        docker("rename",old,p["retainedName"])
    command = p["gate"]["command"]
    container(label, p["container"], ["--network",root.name,"--ip",p["networks"][root.name]["ipv4"],
        "--read-only","--cap-drop=ALL","--tmpfs","/tmp:rw,noexec,nosuid,size=64m,mode=1777","--memory",
        str(p["resilience"]["memory"]["limitBytes"]),"--env-file",str(root/"semantic.env"),
        *(arg for name,target in mounts.items() for arg in mount(base/name,target)),
        "--entrypoint",command[0],p["ci"]["imageId"],*command[1:]])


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
                print(json.dumps(action), flush=True)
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
    require(instance.system_id(site, origin["sourceCid"]) == origin["sourceSystem"], "Origine cambiata")
    names = {m["container"] for m in origin["modules"].values()}
    names.remove(origin["modules"]["semantic"]["container"])
    names.add(load(root/"created/semantic.json")["retainedName"])
    for name in names:
        require(docker("inspect","-f",'{{.State.Running}} {{index .Config.Labels "ouf.lab"}}',name)
                == "false "+label.split("=")[1], "Predecessore attivo o estraneo")
    net, = json.loads(docker("network","inspect",root.name))
    require(net["Id"] == origin["networkId"] and net["Internal"], "Rete cambiata")
    for cid in net["Containers"]:
        networks, mounts = json.loads(docker("inspect","-f",
            '[{{json .NetworkSettings.Networks}},{{json .Mounts}}]',cid))
        require(set(networks) == {root.name} and all(m.get("Name") != origin["volume"] and
                not Path(m["Source"]).is_relative_to(root/"old") for m in mounts), "Accesso origine")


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

    def publication():
        batch = load(out/"d213.json")
        delivery = batch["ontopia"]
        with reader(root,out,"semantic"):
            observed = ontopia_check.publication(dict(site,bootstrapReceipts=batch["receipts"]), "lab_semantic", delivery)
        require(all(delivery[k] == v for k,v in observed.items()), "Catalogo cambiato")

    checks = {name:lambda name=name:health(out if name=="mcp" else root/"created",name) for name in MODULES}
    def postgres():
        peer = load(out/"d213.json")["instanceReceipt"]
        require(instance.system_id(peer,peer["postgresCid"]) == peer["system"] != peer["sourceSystem"], "PostgreSQL")

    def storage():
        profile = load(out/"storage.json")
        folder = Path(profile["root"])
        sea.g.site.configure(folder/"site.json")
        doc = load(folder/profile["configDir"]/"s3.json")
        sea.g.verify(profile,doc,False)

    checks.update(postgres=postgres, seaweedfs=storage, M8_TLS=m8, gateway=lambda:site_access.live(
                      site, root/"new", successor=verified_authority(root, site)),
                  tokens=lambda:refresh(root/"created"), authorization=lambda:permissions(root,site,out,check=True),
                  catalogo=publication, separazione=lambda:separation(root,site,label))
    missing = []
    for name, probe in checks.items():
        try:
            probe()
            print("OK",name)
        except Exception as exc:
            print("Manca",name,type(exc).__name__,str(exc) if type(exc) is ValueError else "")
            missing.append(exc)
    print("Ricevute Ingestion/UDP verificabili con ontopia_check dopo la prima pratica CSV.")
    if any(isinstance(exc,ValueError) for exc in missing):
        raise ValueError("Verifiche discordanti")
    if missing:
        raise TimeoutError


def stop(root, label):
    if (root/"authority-start.json").exists():
        run("systemctl", "stop", "ouf-certificati.timer")
    for name in ("mcp","ingestion","udp","onboarding"):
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
                semantic(root,site,out,label)
            with phase(14):
                for name in ("udp","ingestion"):
                    install(root,out,name)
            with phase(15):
                refresh(out)
                permissions(root,site,out,prepare_after=args.prepare_after)
            with phase(16):
                start_m8(root,site,cfg,out,label)
            with phase(17):
                final = live(root,cfg,out)
            with phase(16):
                refresh(final)
                install(root,final,"mcp")
        elif args.step == "rinnova":
            if not (root/"authority-start.json").exists():
                rotate(root)
            rotate_authority(root)
        elif args.step == "controlla":
            check(root,site,cfg,label)
        elif args.step == "percorso":
            import prova_percorso
            verified_authority(root, site)
            lot = prova_percorso.run(root, site, reader, refresh, phase)
            print("Fine", contract.digest(load(root/"live/d213.json")), contract.digest(lot), flush=True)


def reason(text):
    print("Motivo",re.sub(r"[^A-Za-z0-9 ._—àèéìòù'-]"," ",re.sub(r"[0-9A-Za-z+/=_-]{24,}",
          lambda m: m[0] if re.fullmatch("[A-Za-z_]+",m[0]) else "[omesso]",text))[:200],flush=True)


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
    if sys.argv[1:2] == ["percorso"]:
        reason(("Attesa servizio " if isinstance(exc, (OSError,subprocess.TimeoutExpired)) else "Verifica percorso ")+stage)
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
