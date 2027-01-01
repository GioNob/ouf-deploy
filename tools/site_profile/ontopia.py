"""D-213. Prepare the public Semantic inputs, then reconcile the service-owned publication."""
import argparse
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

from tools.module_release import contract
from tools.platform_restart.mirror import base, file_hash, inventory
from tools.row_model_profiles import H as hash_json, fields, load, require
from . import catalogues, d213, first_features
from .csv_config import flatten
from .generate import Invalid, _publish, _write

ONTO = "https://w3id.org/italia/onto/"
CV = "https://w3id.org/italia/controlled-vocabulary/"
CITIES = CV + "territorial-classifications/cities"


class Incompatible(ValueError):
    """Positive evidence of a source incompatible with the installed policy."""


class LowMemory(MemoryError):
    pass


# Measured on the real mirror of 29/12/2026: 640 MiB is not enough, 768 MiB leaves no margin.
JVM = ("-Xmx1024m", "-XX:+UseSerialGC", "-XX:ActiveProcessorCount=2")
MEMORY_MAX = 1536


def available_mib():
    if sys.platform != "linux":
        return None
    raw = Path("/proc/meminfo").read_text("ascii")
    match = re.search(r"^MemAvailable:\s+(\d+) kB$", raw, re.M)
    return int(match[1]) // 1024 if match else 0


def check_memory():
    available = available_mib()
    if available is not None and available < MEMORY_MAX + 512:
        raise LowMemory


def weekly(source):
    fields(source, "repository branch")
    branch = source["branch"]
    require(contract.valid_repository(source["repository"]) and isinstance(branch, str)
            and len(branch) <= 200 and ".." not in branch
            and all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", part)
                    and not part.endswith((".", ".lock")) for part in branch.split("/")),
            "Verificare repository e ramo OntoPiA")
    return source


def initial(site, policy):
    fields(policy, "decisionRef commit manifestSha256 licenseSha256 labelsSha256 namespaces terms schemes search"
           + (" weekly" if "weekly" in policy else "")
           + (" liveCatalogues" if "liveCatalogues" in policy else ""))
    if "weekly" in policy:
        weekly(policy["weekly"])
    catalogues.validate(policy, site)
    require("access" in site and "catalogHash" not in site["access"], "Omettere i digest derivati, fornire access")
    require(re.fullmatch("[0-9a-f]{40}", policy["commit"])
            and all(contract.matches(contract.SHA, policy[k]) for k in ("manifestSha256", "licenseSha256", "labelsSha256"))
            and re.fullmatch(r"[A-Za-z0-9:._/-]{1,200}", policy["decisionRef"]), "Perimetro D-180 non valido")
    for key in ("terms", "schemes", "namespaces"):
        values = policy[key]
        require(isinstance(values, list) and values and len(set(values)) == len(values)
                and all(isinstance(v, str) and v and len(v) <= 2048 for v in values), "Perimetro " + key)
    prefixes = tuple(policy["namespaces"])
    require(all(v.startswith((ONTO, CV)) and not re.search(r"[\s,]", v) for v in prefixes)
            and all(v.startswith(ONTO) and v.startswith(prefixes) for v in policy["terms"])
            and all(v.startswith(CV) and v.startswith(prefixes) for v in policy["schemes"]), "Namespace non ammesso")
    require(CITIES in policy["schemes"], "Manca lo schema OntoPiA dei Comuni")
    probe = policy["search"]
    fields(probe, "kind intent iri")
    require(probe["kind"] in ("CLASS", "PROPERTY") and probe["iri"] in policy["terms"]
            and probe["intent"] == probe["intent"].strip() and "://" not in probe["intent"]
            and re.fullmatch(r"[^@\x00-\x1f\x7f-\x9f]{1,256}", probe["intent"]), "Ricerca locale")
    _, release = base(site["tenant"], policy["manifestSha256"])
    return dict(site, access=dict(site["access"], catalogHash=release["catalogHash"]))


def snapshot(root, policy):
    require(contract.matches(contract.SHA, policy["manifestSha256"]), "Pin mirror")
    directory = Path(root) / "ontopia" / policy["manifestSha256"]
    require(all(policy[k] == v for k, v in inventory(directory).items()), "Pin o provenienza OntoPiA discordanti")
    return directory


def stage(source, root, policy):
    actual = inventory(source)
    require(all(policy[k] == v for k, v in actual.items()), "Snapshot non approvato")
    target = root / "ontopia" / actual["manifestSha256"]
    require(target.resolve() == target and not target.is_relative_to(source), "Destinazione mirror")
    if not target.exists():
        target.parent.mkdir(exist_ok=True, mode=0o750)
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            copy = Path(tmp)/"mirror"
            shutil.copytree(source, copy, symlinks=True)
            require(inventory(copy) == actual, "Copia OntoPiA discordante")
            _publish(copy, target)
    return snapshot(root, policy)


def same_output(staging, target):
    require(target.is_dir() and not target.is_symlink(), "Destinazione non regolare")
    expected = {p.relative_to(staging) for p in staging.rglob("*")}
    require({p.relative_to(target) for p in target.rglob("*")} == expected,
            "Destinazione esistente diversa, indicare una nuova directory")
    for name in sorted(expected):
        a, b = staging/name, target/name
        require(not b.is_symlink() and (b.is_dir() if a.is_dir() else file_hash(a) == file_hash(b)),
                "Materiali cambiati, indicare una nuova directory")


def properties(site, ctx, directory, policy):
    clients, urls = site["access"]["clients"], ctx["urls"]
    pin = ctx["exchange"]["PIN_CSV"]
    require(pin["from"] == "S" and pin["to"] == "O" and pin["method"] == "GET"
            and pin["path"] == "/api/internal/v2/onboarding/row-model/pin", "Rotta PIN_CSV")
    model = urls["private"] + "/api/internal/v2/onboarding/row-model/"
    remote = dict(tenant=site["tenant"], onboarding_client=clients["onboarding"],
                  catalog_file="/catalogo/catalogo.json", release_file="/catalogo/rilascio.json",
                  pin_uri=urls["exchange"] + pin["path"], attest_uri=model+"attest",
                  invalidate_uri=model+"catalog-changed", token_endpoint=urls["issuer"]+"/protocol/openid-connect/token",
                  client_id=clients["semantic"], client_secret_file="/private/client-semantic")
    row = dict(csv_key_file="/private/csv-semantic", index_readers=clients["ingestion"]+","+clients["udp"], remote=remote)
    providers = dict(source_policy="MIRROR_ONLY", schema_gov=dict(enabled=False),
                     ontopia_mirror=dict(enabled=first_features.enabled("mirror"), snapshot_directory=str(directory),
                                         manifest_sha256=directory.name,
                                         namespace_prefixes=",".join(policy["namespaces"])))
    providers["live"] = dict(gateway_auth=dict(enabled=False))
    publication = dict(policy_ref="D-180")
    workload = clients["mcp"]
    settings = flatten(dict(discovery=dict(selfcheck=dict(policy["search"], tenant=site["tenant"])),
                        providers=providers, row_model=row,
                        delegation=dict(key_file="/config/semanticReadKey", workload=workload),
                        discovery_delegation=dict(key_file="/config/semanticDiscoveryKey", workload=workload),
                        proposal_receipt=dict(key_file="/private/semantic-proposal", workload=workload,
                                              issuer=urls["issuer"], audience=site["audience"]),
                        ontopia_publication=publication),
                   "ouf.semantic.")
    settings.update(flatten(first_features.switches("semantic"), "ouf.semantic."))
    if first_features.enabled("references"):
        require(clients["udp"] and clients["onboarding"] and clients["udp"] != clients["onboarding"],
                "Riferimenti: identità distinte per ricerca e lettura puntuale")
        settings[first_features.REFERENCE_DEFINITIONS] = "true"
        settings["ouf.semantic.reference-definitions.udp-client"] = clients["udp"]
    if "weekly" in policy:
        # Spring reads this overlay once, before binding the provider and row-model beans.
        updates = directory.parent.parent / "ontopia-updates"
        settings["spring.config.import"] = "optional:file:" + str(updates / "current.properties")
    if first_features.live_catalog(site):
        from tools.ontopia_egress import projection
        # The imported resource owns the provider switches. Keep the mirror pins here.
        for key in ("source-policy", "schema-gov.enabled", "live.gateway-auth.enabled", "ontopia-mirror.enabled"):
            del settings["ouf.semantic.providers."+key]
        settings["spring.config.import"] = ",".join(filter(None, (settings.get("spring.config.import"),
                                                                  projection.IMPORT)))
    return settings


def calculate(content, raw, probe, *, required=None, live=None):
    """Run the existing D-144 reader against only BOOT-INF from the qualified JAR."""
    source = Path(__file__).resolve().parents[1] / "semantic_discovery_digest/DiscoveryDigest.java"
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        if live is not None:
            from tools.ontopia_egress import projection
            # Reproduce the container import in this isolated JVM, with no mounted secret.
            require(raw.count(projection.IMPORT.encode()) == 1, "Import cataloghi mancante")
            document = json.loads(live["live.json"])["ouf"]
            expected = "".join(sorted(projection.indexed(document))).encode("ascii")
            require(live["live.properties"] == expected, "Proiezioni cataloghi discordanti")
            (work / "live.properties").write_bytes(expected)
            raw = raw.replace(projection.IMPORT.encode(), b"file:./live.properties")
        (work / "application.properties").write_bytes(raw)
        with zipfile.ZipFile(io.BytesIO(content)) as jar:
            for name in jar.namelist():
                if name.startswith(("BOOT-INF/classes/", "BOOT-INF/lib/")):
                    jar.extract(name, work)
            # The launcher serves the root of the JAR too, and D-144 binds the build it reads there.
            build = work / "BOOT-INF/classes/META-INF/build-info.properties"
            build.parent.mkdir(parents=True, exist_ok=True)
            build.write_bytes(jar.read("META-INF/build-info.properties"))
        cp = "BOOT-INF/classes:BOOT-INF/lib/*"
        # The container receives this switch as a variable, and Semantic counts its effect in the frame.
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        if first_features.discovery_v2(live is not None):
            env[first_features.DISCOVERY_ENV["semantic"]] = "true"

        def run(*cmd):
            check_memory()
            executable = shutil.which(cmd[0])
            require(executable, "Calcolatore D-144, serve JDK 21 nel PATH")
            try:
                result = subprocess.run([executable, *cmd[1:]], cwd=work, env=env,
                                        capture_output=True, timeout=900)
            except subprocess.TimeoutExpired:
                raise TimeoutError from None
            if result.returncode < 0:
                raise TimeoutError
            require(result.returncode == 0, "Calcolatore D-144, ricerca locale o configurazione Semantic non validi")
            return result.stdout

        run("javac", "-J-Xmx256m", "-proc:none", "-parameters", "-cp", cp, "-d", "out", str(source))
        extra = []
        if required:
            (work / "required.json").write_text(json.dumps(required), encoding="ascii")
            extra.append("-Dd213.required=true")
        output = run("java", *JVM, *extra, "-Dd213.search="+probe["intent"], "-Dd213.kind="+probe["kind"],
                     "-Dd213.iri="+probe["iri"], "-cp", "out:"+cp,
                     "it.comune.trieste.ouf.semantic.adapters.discovery.DiscoveryDigest")
        matches = re.findall(rb"^D144=([0-9a-f]{64})$", output, re.M)
        require(len(matches) == 1 and output.splitlines().count(b"D213-LOCAL") == 1,
                "Frame D-144 assente o ambiguo o ricerca locale fallita")
        if live is not None:
            from .ontopia_check import registered
            reports = re.findall(rb"^D213-BIND=(.+)$", output, re.M)
            require(len(reports) == 1, "Inventario del calcolatore assente")
            registered(document["semantic"]["providers"], json.loads(reports[0]))
        return matches[0].decode()


def prepare(site, policy, ctx, staging, content, service, *, baseline=None, delivery=False):
    """The delivery check has neither the target's mirror nor its Java: same settings, unbound frame."""
    directory = (Path(site["root"])/"ontopia"/policy["manifestSha256"] if delivery
                 else snapshot(site["root"], policy))
    catalog, release = base(site["tenant"], directory.name)
    _write(staging / "catalogo.json", catalog)
    _write(staging / "rilascio.json", release)
    path = staging / "semantic.properties"
    basic = path.read_bytes()
    settings = properties(site, ctx, directory, policy)
    raw = basic + d213.properties_bytes(settings)
    path.write_bytes(raw)
    files = {}
    if first_features.live_catalog(site):
        from tools.ontopia_egress import projection
        files = projection.files(catalogues.configuration(site))
        for name, data in files.items():
            d213.private_bytes(staging/name, data)
    inputs = dict(tenant=site["tenant"], policy=policy, jarSha256=d213.sha(content),
                  propertiesSha256=d213.sha(raw), snapshot=str(directory))
    if files:
        inputs["liveFiles"] = {name: d213.sha(data) for name, data in files.items()}
    if delivery:
        frame = d213.digest(["unbound", "frame"])
    elif baseline is None:
        frame = calculate(content, raw, policy["search"], **({"live": files} if files else {}))
    else:
        # Only the in-process rehearsal supplies its own earlier D-144 result.
        require(all(baseline[k] == v for k, v in inputs.items()) and baseline["phase"] == "BASE"
                and contract.matches(contract.SHA, baseline["frame"]), "Input D-144 cambiati")
        frame = baseline["frame"]
    require(delivery or snapshot(site["root"], policy) == directory, "Mirror cambiato")
    result = dict(inputs, frame=frame, catalogHash=release["catalogHash"], phase="BASE")
    result["readOnly"] = {"semantic.properties": d213.SPRING, "catalogo.json": "/catalogo/catalogo.json",
                          "rilascio.json": "/catalogo/rilascio.json", str(directory): str(directory)}
    if files:
        result["readOnly"].update({name: projection.MOUNT+name for name in (*files, "client-semantic")})
    if "weekly" in policy:
        updates = str(directory.parent.parent / "ontopia-updates")
        result["readOnly"][updates] = updates
    # RowModelRemoteConfiguration.rowModelOutbox binds the ACK to this destination.
    result["destinationSha256"] = d213.sha("\n".join(settings["ouf.semantic.row-model.remote."+key]
        for key in ("client-id", "onboarding-client", "invalidate-uri", "token-endpoint")).encode())
    if service:
        from .ontopia_check import publication
        result.update(publication(site, service, result))
    return result


def received(expected, ingestion, udp):
    require(expected, "Nessun artefatto richiesto")
    if not expected <= ingestion or not expected <= udp:
        raise TimeoutError


def main(argv=None):
    parser = argparse.ArgumentParser(description="Inventario del mirror v2 con LICENSE, copia dopo approvazione")
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--stage", nargs=2, type=Path, metavar=("DISTINTA", "PERIMETRO"))
    args = parser.parse_args(argv)
    try:
        source = args.snapshot.absolute()
        if args.stage:
            site, policy = map(load, args.stage)
            initial(site, policy)
            root = Path(site["root"])
            require(root.is_absolute() and root.is_dir() and root.resolve() == root
                    and all(not root.is_relative_to(p) and not Path(p).is_relative_to(root)
                            for p in site["origin"].get("paths", [])), "Radice nuova separata richiesta")
            print(stage(source, root, policy))
        else:
            print(json.dumps(inventory(source), sort_keys=True))
        return 0
    except (OSError, TimeoutError):
        print("Attesa I/O, ripetere con gli stessi pin", file=sys.stderr)
        return 75
    except (KeyError, TypeError, ValueError, Invalid) as exc:
        print(str(exc) if type(exc) is ValueError else "Snapshot o distinta non validi", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
