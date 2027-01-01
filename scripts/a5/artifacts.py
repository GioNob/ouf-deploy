"""Collect immutable publisher inputs in an isolated Linux workspace."""
from functools import cache
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

from tools.module_release import contract, provenance
from tools.release_kit import github_retry
from tools.row_model_profiles import load, require
from tools.site_profile import d213, endpoints, evidence, first_features, ontopia, shared_contracts
from tools.site_profile.d213 import MODULES
from tools.site_profile.first_site import sql_directories, SOCKET
from tools.site_profile.foundation import put
from tools.site_profile.recovery import DEFAULTS

REPO = Path(__file__).resolve().parents[2]
HERE = REPO/"tests/integration"
WEED = "sha256:d23a50eb6cf56dc994ddc10f43590cc9a8a22a20019cab36d4ad00c3ad3b4af2"
LOCK = load(HERE/"prova-generale.json")
CI = Path("/lab/ci")
TOKEN = ""


def save(path, value):
    put(path, json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def run(*args, data=None, timeout=180, env=None, stdin=None, cwd=None):
    proof = len(args) > 2 and args[2] == HERE/"test_postgres_generation.py"
    try:
        result = subprocess.run(args, input=data, capture_output=True, timeout=timeout, env=env, stdin=stdin, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired) as exc:
        if proof:
            raise ValueError("POSTGRES_PROOF_TIMEOUT" if isinstance(exc, subprocess.TimeoutExpired)
                             else "POSTGRES_PROOF_UNAVAILABLE") from None
        raise
    if result.returncode:
        if proof:
            sys.path.insert(0, str(HERE))
            import prova_postgres
            raise prova_postgres.failure(result.stderr)
        if Path(args[0]).name == "mvn":
            maven(result.stdout.decode(errors="replace"))
        if Path(args[0]).name in ("git","openssl","keytool","mount","java") or cwd:
            raise ValueError("LOCAL_TOOL_FAILED")
        raise TimeoutError("LOCAL_TOOL_FAILED")
    return result.stdout.decode().strip()


def maven(text):
    """Only an unreachable repository is a wait. A red build of public sources says why and stops here."""
    rows = [line.strip()[:300] for line in text.splitlines() if "ERROR" in line or "FAILURE" in line]
    if not re.search(r"Could not (?:transfer|resolve|find)|Connection|timed out|Unknown host", "\n".join(rows)):
        # The output stays private: a code tells which known cause stopped the build.
        for sign, code in (("release version", "MAVEN_JDK_VERSION"), ("COMPILATION ERROR", "MAVEN_COMPILATION_FAILED"),
                           ("There are test failures", "MAVEN_TESTS_FAILED")):
            if sign in "\n".join(rows):
                raise ValueError(code)
        raise ValueError("MAVEN_BUILD_FAILED")
    raise TimeoutError("MAVEN_DEPENDENCY_UNAVAILABLE")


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


def publisher_inputs(*, functional=False):
    from tools.site_profile.first_site import publisher_template
    modules, gateway = publisher_template()
    live = {"meaningVerification":True} if functional and first_features.enabled("external") else {}
    return dict(modules=modules, gateway=gateway, snapshot="/lab/snapshot", **live,
                sources={k:"/lab/"+k for k in LOCK["runs"]})


def control_inventory(cfg):
    return dict(image=cfg["control"], endpoints=cfg["controlHandlers"])


def reader_inventory(module, content):
    spec = evidence.PROFILES[module+"-acquisition-reader"]
    try:
        handlers = endpoints.inventory(module, content, {})
    except ValueError as exc:
        raise ValueError(f"{module} - verificare {spec.main} e avvio del lettore") from exc
    require((spec.role, "POST", spec.endpoint) in handlers,
            module+" - manca POST "+spec.endpoint)


def gateway_inventory(bundle, *, live=False):
    from tools.privileged_executor.gateway_policy import ROUTES, PUBLIC, INTERNAL, object_routes_valid, reference_routes_valid
    routes = {r["id"]:r["body"] for r in bundle["resources"] if r["kind"] == "routes"}
    require(routes and all((body.get("labels") or {}).get("ouf-exposure") in ("public", "internal")
                           for body in routes.values()), "Gateway - manca ouf-exposure public/internal sulle rotte")
    from tools.site_profile import access
    require(object_routes_valid(bundle["resources"], {"$installation": PUBLIC}, first_features.enabled("csvPublicLinks")),
            "Gateway - grammatica degli indirizzi pubblici discordante")
    private = {"$installation": INTERNAL}
    require(reference_routes_valid(bundle["resources"], private, {"$installation":"iam.thsClientId"},
                                   first_features.enabled("references")), "Gateway - riferimenti discordanti")
    access.check_version_routes(bundle["resources"], private)
    access.check_placeholders(bundle["placeholders"], live)
    access.check_private_verification(routes, live)
    names = {p["name"] for p in bundle["placeholders"]}
    for name, route in ROUTES.items():
        if route.service in evidence.PROFILES:
            require(name in routes and routes[name]["labels"]["ouf-exposure"] == "internal",
                    "Gateway - manca rotta interna "+route.service)
            require({"services.bindings."+route.service, "services.ports."+route.service} <= names,
                    "Gateway - manca destinazione "+route.service)


def collect(root, source, cfg, run=run, *, inspect_onboarding=None):
    shared_contracts.check(cfg["sources"], LOCK["runs"])
    discovery = first_features.discovery_v2(cfg.get("meaningVerification",False))
    if discovery:
        from tools.site_profile import catalogues
        catalogues.check_mcp(Path(cfg["sources"]["mcp"]))
    inbox = root/"new/inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    rows = cfg["modules"]
    require(rows.keys() == MODULES.keys(), "Servono cinque moduli")
    require(all(type(row["memoryMiB"]) is int and row["memoryMiB"] > 64 for row in rows.values()), "Memoria")
    cfg["recovery"] = DEFAULTS | cfg.get("recovery", {})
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
                gateway_inventory(bundle, live=cfg.get("meaningVerification", False))
                names = {p["name"] for p in bundle["placeholders"]}
                require("gateway.managedUploadMediaTypes" not in names or
                        row["values"].get("gateway.managedUploadMediaTypes") == first_features.FILE_MEDIA_TYPES,
                        "Gateway, formati di caricamento diversi dal primo sito")
            continue
        d213._package(dict(module=name, ci=ci), name)
        with tempfile.TemporaryFile() as archive:
            facts = contract.package(dict(ci=ci, inbox=str(inbox)), archive,
                                     migrations_field="flywayMigrations" if name == "semantic" else None)
            jar = MODULES[name][-1]
            if jar:
                loc = "classpath:db/migration" + (",classpath:db/lot" if name == "udp" else "")
                inspect = inspect_onboarding if name == "onboarding" else None
                if name+"-acquisition-reader" in evidence.PROFILES:
                    inspect = lambda content: reader_inventory(name, content)
                if discovery and name in ("semantic","onboarding"):
                    def inspect(content, previous=inspect):
                        from io import BytesIO
                        with zipfile.ZipFile(BytesIO(content)) as jar_file:
                            catalogues.check_jar(name, jar_file)
                        if previous:
                            previous(content)
                history = d213.java_rows(archive, jar, loc, facts.get("migrations"), inspect, module=name)
                save(root/(name+"-history.json"), history)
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
    from tools.site_profile import csv_limits
    for role, path in csv_limits.compiled_columns(cfg["sources"]).items():
        checkout = Path(cfg["sources"][role])
        run("git", "-C", checkout, "ls-files", "--error-unmatch", "--", path.relative_to(checkout))
    matrix = load(Path(cfg["sources"]["gateway"])/"contracts/ouf.codelist-exchange.v1/routes.json")
    save(inbox/(contract.digest(matrix)+".json"), matrix)
    save(root/"policy.json", load(source/"policy.json"))
    save(root/"lock.json", cfg)


def schema_proof(root, cfg):
    inbox = root/"new/inbox"
    row = cfg["modules"]["mcp"]
    save(inbox/"proof-input.json", dict(modules=dict(mcp=row)))
    path = root/"schema.json"
    if not path.exists():
        env = dict(os.environ, OUF_D213_EMPTY="1", OUF_D213_SITE=str(inbox/"proof-input.json"),
                   OUF_SQL_HISTORY=str(root),
                   OUF_SQL_DIRECTORIES=json.dumps(sql_directories(cfg)), POSTGIS_IMAGE=cfg["postgres"])
        out = run(sys.executable, "-B", HERE/"test_postgres_generation.py",
                  "SeparatePostgres.test_real_migrations", env=env, timeout=1200)
        match = re.search(r"MCP schemaProofSha256 ([0-9a-f]{64})", out)
        require(match, "MCP_SCHEMA_PROOF_MISSING")
        save(path, match[1])
    return load(path)


def http_exit(status):
    return 75 if status in (408, 425, 429) or 500 <= status < 600 else 2


def pin(name, observed, expected):
    require(contract.matches(contract.SHA, observed) and expected in (None, observed), "digest")
    print(name, observed, flush=True)
    return observed


def request(url, target=None, *, public=False, page=False):
    import requests
    github_retry.wait()
    headers = {"Authorization": "Bearer "+TOKEN} if not public and url.startswith("https://api.github.com/") else {}
    try:
        with requests.get(url, headers=headers, timeout=(15, 90), stream=True) as response:
            status = response.status_code
            if headers and status in (401, 404):
                return request(url, target, public=True, page=page)
            if status != 200:
                print("HTTP", status, flush=True)
                if github_retry.retry(status, response.headers, lambda: response.text[:4096]):
                    raise TimeoutError
                if status == 404 and re.search(r"/git/(trees|blobs)/[0-9a-f]{40}",url):
                    return None
                if page and status == 404:
                    raise TimeoutError
                raise SystemExit(http_exit(status))
            if target is None:
                data = response.json()
                return (data, response.links) if page else data
            with target.open("wb") as stream:
                for chunk in response.iter_content(1 << 20):
                    stream.write(chunk)
    except requests.RequestException:
        raise TimeoutError from None


def pages(url, *, public=False, artifacts=False):
    """Keep the original repository and filters, never forward a bearer to a Link URL."""
    if "per_page=" not in url:
        url += ("&" if "?" in url else "?") + "per_page=100"
    rows, seen = [], set()
    total = None
    number = 1
    announced = False
    try:
        while True:
            data, links = request(url if number == 1 else f"{url}&page={number}", public=public, page=True)
            if artifacts:
                count = data["total_count"]
                if type(count) is not int or count < 0 or total not in (None, count):
                    raise TimeoutError
                total = count
                data = data["artifacts"]
            if not isinstance(data, list) or len(data) > 100 or (announced and not data):
                raise TimeoutError
            for item in data:
                ident = item.get("id", item.get("number"))
                if ident is not None:
                    if ident in seen:
                        raise TimeoutError
                    seen.add(ident)
            rows.extend(data)
            announced = "next" in links
            if artifacts:
                if len(rows) > total or (announced and len(rows) == total):
                    raise TimeoutError
                more = len(rows) < total
            else:
                # Without a Link header a full page needs one more probe.
                more = announced or (not links and len(data) == 100)
            if not more:
                return rows
            if not data:
                raise TimeoutError
            number += 1
    except (TimeoutError, KeyError, TypeError, AttributeError, ValueError):
        print("Elenco GitHub incompleto, pagina", number, flush=True)
        raise TimeoutError("Elenco GitHub incompleto") from None


def repository_reader(repo):
    @cache
    def get(path):
        url = "https://api.github.com/repos/" + repo + path
        endpoint = path.partition("?")[0]
        if endpoint.endswith("/artifacts"):
            return pages(url, artifacts=True)
        if endpoint.endswith("/pulls"):
            return pages(url)
        return request(url)
    return get


def download(repo, run, artifact, name, expected, *, directory=CI, fetch=request):
    expiry = artifact["expires_at"]
    require(re.fullmatch(r"[0-9T:Z.+-]+", expiry), "expiry")
    print(name, "scadenza UTC", expiry, flush=True)
    if artifact["expired"]:
        print(name, "SCADUTO, serve una nuova run qualificata")
        raise SystemExit(2)
    digest = artifact["digest"]
    require(digest.startswith("sha256:"), "GitHub digest")
    sha = pin(name, digest[7:], expected)
    dest = directory/(sha+".zip")
    if not dest.exists():
        tmp = dest.with_suffix(".part")
        fetch(f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact['id']}/zip", tmp)
        require(ontopia.file_hash(tmp) == sha, "ZIP")
        tmp.replace(dest)
    require(ontopia.file_hash(dest) == sha, "ZIP")
    link = directory/(name+".zip")
    if not link.exists():
        os.link(dest, link)
    require(link.samefile(dest), "artifact changed")
    return dest


def checkout(repo, commit, dest):
    if not (dest/".git").exists():
        run("git", "init", "-q", dest)
    git = ("git", "-C", dest)
    if not (dest/".git/FETCH_HEAD").exists() or subprocess.run(
            [*git, "cat-file", "-e", commit], capture_output=True).returncode:
        fetch = subprocess.run([*git, "fetch", "--depth=1", "--no-tags", "https://github.com/"+repo+".git", commit],
                               capture_output=True, timeout=600)
        if fetch.returncode:
            raise TimeoutError
    run(*git, "checkout", "--detach", commit)
    require(run(*git, "rev-parse", "HEAD") == commit, "HEAD")
    return run(*git, "rev-parse", "HEAD^{tree}")


def image(ci, name, dest, get):
    with zipfile.ZipFile(dest) as z:
        if name == "mcp":
            ci.update(publisherCommit=z.read("source-commit.txt").decode().strip(), imageName="ouf-mcp",
                      tag="ci", imageId=z.read("image-id.txt").decode().strip())
        else:
            manifest = json.loads(z.read("manifest.json"))
            ci.update(imageName=manifest["imageTag"].split(":")[0], imageId=manifest["imageId"])
    selected = provenance.select_artifact(ci, ci["runId"], ci["artifactId"], get, artifact_prefix=ci["artifactPrefix"])
    require(selected["zipSha256"] == ci["zipSha256"], "publisher")
    with tempfile.TemporaryFile() as archive:
        facts = contract.package(dict(ci=ci, inbox=str(CI)), archive, transport=True,
                                 migrations_field="flywayMigrations" if name == "semantic" else None)
        provenance.verify_tested_tree(selected, facts, get)
        if name == "mcp":
            ci["transportSha256"] = facts["transportSha256"]
        if name == "semantic":
            d213.java_rows(archive, MODULES[name][-1], "classpath:db/migration", facts["migrations"],
                               (CI/"semantic.jar").write_bytes)
        archive.seek(0)
        run("docker", "load", stdin=archive, timeout=300)
    ident = docker("image", "inspect", "-f", "{{.Id}}", facts["imageTag"])
    require(ident in facts["verifiedImageIds"], "Docker store")
    ci["imageId"] = ident


def publisher(cfg, role, repo, commit, run, prefix, *extra):
    repo = first_site_owner()+"/"+repo
    print(role, commit, run, flush=True)
    src = Path(cfg["sources"][role])
    tree = checkout(repo, commit, src)

    get = repository_reader(repo)
    meta = get(f"/actions/runs/{run}")
    # The PR may have newer commits. The run and its branch identify the pinned one.
    pr, = [p for p in get("/commits/"+commit+"/pulls") if p["head"]["ref"] == meta["head_branch"]]
    artifacts = get(f"/actions/runs/{run}/artifacts")
    name = "m8" if role == "gateway" else role
    for key, label in [(name, prefix), *(("evidence", x) for x in extra)]:
        matches = [a for a in artifacts if a["name"] == f"{label}-{run}"]
        if not matches:
            print(key, "artefatto assente o scaduto", flush=True)
        artifact, = matches
        path = download(repo, run, artifact, key, LOCK["sha256"][key])
        common = dict(repository=repo, workflow=Path(meta["path"]).name, sourceCommit=commit,
                      pullRequest=pr["number"], runId=run, runAttempt=meta["run_attempt"],
                      artifactId=artifact["id"], zipSha256=path.stem)
        if key == "evidence":
            selected = provenance.select_artifact(ci, run, artifact["id"], get, artifact_prefix=label)
            require(selected["zipSha256"] == path.stem, "evidence")
            cfg["modules"]["mcp"]["evidenceSha256"] = path.stem
            continue
        if key == "m8":
            # The artifact ID identifies the authority image. The local bundle has no GitHub ID.
            cfg["gateway"]["ci"].update(common)
            built_images(cfg)
            ci = dict(manifestSchema="ouf.gateway-authority-tested-image.v1")
        else:
            ci = cfg["modules"][role]["ci"]
        ci.update(common, sourceTree=tree, artifactPrefix=prefix)
        if role == "mcp":
            ci["sourceBranch"] = pr["head"]["ref"]
        image(ci, key, path, get)
        if key == "m8":
            cfg["m8"] = ci["imageId"]


def bundle(cfg):
    src = Path(cfg["sources"]["gateway"])
    ci = cfg["gateway"]["ci"]
    if first_features.discovery_v2(cfg.get("meaningVerification",False)):
        publisher = src/"tools/gateway_release_bundle.py"
        require(publisher.is_file() and "--csv-external-discovery-v2" in publisher.read_text(encoding="utf-8"),
                "Gateway senza CSV_EXTERNAL_DISCOVERY_V2, aggiornare la distinta")
    with tempfile.TemporaryDirectory() as work:
        run(sys.executable, "-B", "-m", "tools.gateway_release_bundle", "--output", work,
                "--workflow-path", ".github/workflows/ci.yml", "--run-id", str(ci["runId"]),
                *first_features.gateway_options(LOCK["gatewayOptions"], live=cfg.get("meaningVerification", False)), cwd=src)
        path = CI/"gateway.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name in ("SHA256SUMS", "bundle.json", "manifest.json"):
                archive.writestr(zipfile.ZipInfo(name), (Path(work)/name).read_bytes())
        ci["zipSha256"] = pin("gateway", ontopia.file_hash(path), LOCK["sha256"]["gateway"])


def media_types(cfg):
    cfg["gateway"]["values"]["gateway.managedUploadMediaTypes"] = first_features.FILE_MEDIA_TYPES


def storage(cfg):
    lock = load(REPO/LOCK["seaweed"])
    build = lock["qualification"]["runId"]
    repo = deploy_repository()
    producer = lock["producerArtifact"]
    print("SeaweedFS scadenza registrata", producer["expiresAt"], flush=True)
    art = request(f"https://api.github.com/repos/{repo}/actions/artifacts/{producer['id']}")
    require(art["id"] == producer["id"] and art["workflow_run"]["id"] == build
                and art["name"] == f"seaweedfs-452-generation33-candidate-image-{build}", "SeaweedFS")
    path = download(repo, build, art, "seaweed", producer["digest"][7:])
    with zipfile.ZipFile(path) as archive, tempfile.TemporaryFile() as tar:
        member, = [n for n in archive.namelist() if Path(n).name == "runtime.docker.tar"]
        with archive.open(member) as stream:
            pin("runtime.docker.tar", contract.checksum(stream, tar), lock["image"]["dockerArchiveSha256"])
        tar.seek(0)
        run("docker", "load", stdin=tar)
    cfg["weed"] = weed_image()
    pg = LOCK["sha256"]["postgres"]
    if pg is None:
        raw = run("docker", "buildx", "imagetools", "inspect", "postgis/postgis:17-3.5")
        pg = re.search(r"(?m)^Digest:\s+sha256:([a-f0-9]{64})$", raw)[1]
    refs = dict(LOCK["images"], postgres="postgis/postgis@sha256:"+pin("postgres", pg, LOCK["sha256"]["postgres"]))
    for key, ref in refs.items():
        require(re.fullmatch(r"[\w./-]+@sha256:[a-f0-9]{64}", ref), "registry digest")
        print(key, ref, flush=True)
        docker("pull", "--platform=linux/amd64", ref, timeout=300)
        cfg[key] = docker("image", "inspect", "-f", "{{.Id}}", ref)


def snapshot(cfg):
    repo, commit = LOCK["ontopia"]
    target = Path(cfg["snapshot"])
    if not target.exists():
        src = Path("/lab/ontopia")
        checkout(repo, commit, src)
        with tempfile.TemporaryDirectory(dir="/lab") as work:
            stage = Path(work)/"snapshot"
            ontopia.check_memory()
            run("java", *ontopia.JVM, "-Dloader.main=it.comune.trieste.ouf.semantic.adapters.discovery.OntopiaSnapshotBuilder",
                    "-cp", CI/"semantic.jar", "org.springframework.boot.loader.launch.PropertiesLauncher",
                    src, stage, timeout=1200)
            shutil.copyfile(src/"LICENSE.md", stage/"LICENSE")
            stage.rename(target)
    policy = ontopia.inventory(target)
    require(policy["commit"] == commit, "OntoPiA")
    pin("snapshot", policy["manifestSha256"], LOCK["sha256"]["snapshot"])
    namespace = ontopia.ONTO+"CLV/"
    term = namespace+"Address"
    policy.update(decisionRef="lab/D-180", namespaces=[namespace, ontopia.ONTO+"TI/", ontopia.CITIES],
                  schemes=[ontopia.CITIES], terms=[term, namespace+"fullAddress", namespace+"hasCity", namespace+"postCode"],
                  search=dict(kind="CLASS", intent="Address", iri=term))
    save(CI/"policy.json", policy)


def hosted_bundle(cfg):
    # GitHub dispatch verifies the release artifact ID itself, never the M8 ID.
    ci = cfg["gateway"]["ci"]
    repo, run_id = ci["repository"], ci["runId"]
    get = repository_reader(repo)
    items = get(f"/actions/runs/{run_id}/artifacts")
    matches = [a for a in items if a["name"] == f"gateway-release-bundle-{run_id}"]
    require(len(matches) == 1, "Serve un bundle Gateway pubblicato per il runner GitHub")
    item, = matches
    selected = provenance.select_artifact(ci,run_id,item["id"],get,artifact_prefix="gateway-release-bundle")
    path = download(repo, run_id, item, "gateway", LOCK["sha256"]["gateway"])
    require(selected["zipSha256"] == path.stem, "Provenienza Gateway")
    ci.update(selected)
    cfg["gatewayPublication"] = {key:ci[key] for key in ("runId","artifactId","zipSha256")}


def java_env():
    # sudo may restore another JAVA_HOME from /etc/environment: Maven must use the javac on PATH.
    javac = shutil.which("javac")
    require(javac and re.match(r"javac 21(?:\.|$)", run(javac, "-version")), "Installare il JDK 21 e sceglierlo come javac")
    return dict(os.environ, JAVA_HOME=str(Path(javac).resolve().parents[1]))


def complete_image(path, role):
    """Docker saves and loads an image with missing content without an error. Only creating a container fails."""
    with tarfile.open(path) as tar:
        blobs = {n.rpartition("/")[2] for n in tar.getnames() if n.startswith("blobs/sha256/")}
        found = []

        def read(name):
            with tar.extractfile(name) as f:
                return json.loads(f.read())

        def walk(row):
            digest = row["digest"].removeprefix("sha256:")
            platform = row.get("platform")
            if platform and (platform["os"], platform["architecture"]) != ("linux", "amd64"):
                return
            if digest not in blobs:
                found.append("manifest")
                return
            doc = read("blobs/sha256/"+digest)
            if "manifests" in doc:
                for item in doc["manifests"]:
                    walk(item)
                return
            present = [part["digest"].removeprefix("sha256:") in blobs for part in (doc["config"], *doc["layers"])]
            found.append("" if all(present) else "%s, livelli %d su %d" % (
                "configurazione presente" if present[0] else "configurazione assente", sum(present[1:]), len(present)-1))

        for item in read("index.json")["manifests"]:
            walk(item)
    if "" not in found:
        print("Immagine incompleta", role, *found, flush=True)
        raise ValueError("Immagine incompleta "+role)


def save_image(ident, role, target):
    docker("image", "save", "--output", target, ident, timeout=600)
    complete_image(target, role)


BUILT = ("control", "catalog-egress")


def built_images(cfg):
    """Docker does not download again the content of base layers that a loaded image already unpacked. An image
    built after loading another one with the same base would be saved empty: build before the first load."""
    control_image(cfg)
    if cfg.get("meaningVerification", False):
        src = Path(cfg["sources"]["gateway"])
        # The collector runs with umask 077. The relay runs as an ordinary user and must read its public sources.
        for path in (src/"tools").glob("*.py"):
            path.chmod(path.stat().st_mode | 0o444)
        cfg["catalog-egress"] = docker("build", "--quiet", "-f", src/"deploy/live-catalog/Dockerfile",
                                       src, timeout=600).splitlines()[-1]
        # An image that cannot start would be found only on the installed machine, as a port that never opens.
        docker("run", "--rm", "--network", "none", "--entrypoint", "python", cfg["catalog-egress"],
               "-B", "-c", "import tools.live_http", timeout=120)
        save_image(cfg["catalog-egress"], "catalog-egress", CI/"catalog-egress.tar")


def control_image(cfg):
    # The Gateway CI tests this producer but publishes only the authority image.
    src = Path(cfg["sources"]["gateway"])
    require(run("git", "rev-parse", "HEAD", cwd=src) == cfg["gateway"]["ci"]["sourceCommit"],
            "Revisione del produttore Gateway")
    sdk = src/"vendor/authorization-sdk"
    run("sha256sum", "--check", "--status", "SOURCE_SHA256SUMS", cwd=sdk)
    for project, goal in ((sdk, "install"), (src/"operational-owner", "verify")):
        run("mvn", "-B", "-ntp", "-f", project/"pom.xml", goal, timeout=1200, env=java_env())
    # The collector runs with umask 077. The unprivileged JVM must be able to read the public jar.
    jar, = (src/"operational-owner/target").glob("gateway-operational-owner-*.jar")
    require(jar.is_file() and not jar.is_symlink(), "Artefatto controllo Gateway")
    from tools.site_profile import endpoints
    cfg["controlHandlers"] = sorted(endpoints.inventory("control", jar.read_bytes(), {}))
    jar.chmod(0o644)
    cfg["control"] = docker("build", "--quiet", src/"operational-owner", timeout=600).splitlines()[-1]
    require(contract.matches(contract.IMAGE, cfg["control"]), "Immagine controllo Gateway")
    save_image(cfg["control"], "control", CI/"control.tar")
    print("Immagine control completa", flush=True)


def selected_sql(role, commit, get, *, live=False):
    """Read the selected Git tree, including both UDP locations, before checkout."""
    from tools.module_release import bootstrap, flyway
    roots = sql_directories(dict(sources=dict.fromkeys(MODULES, "")))[role]
    paths = {p.lstrip("/") for p in ([roots] if isinstance(roots,str) else roots)}
    if not contract.matches("[0-9a-f]{40}",commit):
        return False
    tree = get("/git/trees/"+commit+"?recursive=1")
    if not isinstance(tree,dict):
        return False
    if tree.get("truncated") is not False:
        # A recursive response may hit the provider's size limit.
        entries = []
        for directory in sorted(paths):
            subtree = commit
            for part in directory.split("/"):
                node = get("/git/trees/"+subtree)
                if not node or node.get("truncated") is not False:
                    raise TimeoutError
                subtree = next((r["sha"] for r in node["tree"]
                                if r["type"] == "tree" and r["path"] == part), None)
                if not subtree:
                    return False
            node = get("/git/trees/"+subtree)
            if not node or node.get("truncated") is not False:
                raise TimeoutError
            entries.extend(dict(row,path=directory+"/"+row["path"]) for row in node["tree"])
        tree = dict(tree=entries)
    files = sorted((Path(row["path"]).name, row["sha"]) for row in tree["tree"]
                   if row["type"] == "blob" and row["path"].endswith(".sql")
                   and row["path"].rsplit("/",1)[0] in paths)
    names = [name for name, _ in files]
    if role == "mcp":
        if len(files) not in bootstrap.MCP_INVENTORIES or d213.MCP_REQUIRED not in names:
            return False
        inventory = []
        for index,(name,sha) in enumerate(files,1):
            if not name.startswith(f"{index:03d}_") or not contract.matches("[0-9a-f]{40}",sha):
                return False
            blob = get("/git/blobs/"+sha)
            if blob["encoding"] != "base64" or blob["sha"] != sha:
                return False
            inventory.append(hashlib.sha256(base64.b64decode(blob["content"])).digest())
        return bootstrap.mcp_inventory(inventory)
    d213.required_migrations(role, names)
    versions = [flyway.migration_version(name) for name in names]
    count, last = d213.JAVA[role][2:]
    if role == "onboarding":
        from tools.site_profile.catalogues import DISCOVERY_MIGRATIONS
        if not first_features.discovery_v2(live) and not DISCOVERY_MIGRATIONS.intersection(names):
            count, last = 137, "140"
        elif not DISCOVERY_MIGRATIONS.issubset(names):
            return False
    return (len(versions) == len(set(map(flyway.version_key, versions))) == count
            and max(versions,key=flyway.version_key) == last)


def preflight(*, hosted=True, live=False):
    """Check all selected Actions ZIPs before the first checkout or download."""
    missing = [role+" SQL" for role in MODULES if role not in LOCK["runs"]]
    for role, (repo, commit, run_id, prefix, *extra) in LOCK["runs"].items():
        get = repository_reader(first_site_owner()+"/"+repo)
        if role in MODULES:
            try:
                valid = selected_sql(role, commit, get, live=live)
            except (ValueError, contract.Held, KeyError, TypeError, AttributeError):
                valid = False
            if not valid:
                expected = ("inventario MCP qualificato con "+d213.MCP_REQUIRED if role == "mcp"
                            else "%d migrazioni fino a V%s" % d213.JAVA[role][2:])
                missing.append(f"{role} SQL ({expected})")
        rows = get(f"/actions/runs/{run_id}/artifacts")
        wanted = [(role, prefix)]
        if role == "gateway":
            wanted = [("m8",prefix)]
            if hosted:
                wanted.append(("gateway","gateway-release-bundle"))
        wanted.extend(("evidence", label) for label in extra)
        for key,label in wanted:
            found = [r for r in rows if r.get("name") == f"{label}-{run_id}"]
            if len(found) != 1 or not available(found[0], LOCK["sha256"][key]):
                missing.append(key)
            elif key == "gateway":
                published = found[0]
    sea = load(REPO/LOCK["seaweed"])
    producer = sea["producerArtifact"]
    art = request(f"https://api.github.com/repos/{deploy_repository()}/actions/artifacts/{producer['id']}")
    if (not available(art, producer["digest"][7:]) or art.get("id") != producer["id"]
            or art.get("workflow_run",{}).get("id") != sea["qualification"]["runId"]):
        missing.append("seaweed")
    if missing:
        print("Pubblicazioni assenti, scadute o discordanti:", *missing,
              "— qualificare nuove run e aggiornare la selezione", flush=True)
        raise ValueError("Pubblicazioni: "+", ".join(missing))
    if hosted:
        published_bundle(first_site_owner()+"/"+LOCK["runs"]["gateway"][0], published, live=live)


def published_bundle(repo, item, *, live=False):
    """Read the selected bundle before the long collection: its routes must already match the chosen features."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)/"bundle.zip"
        request(f"https://api.github.com/repos/{repo}/actions/artifacts/{item['id']}/zip", path)
        require("sha256:"+ontopia.file_hash(path) == item["digest"], "ZIP")
        with zipfile.ZipFile(path) as z:
            require(z.getinfo("bundle.json").file_size <= 64 << 20, "Dimensione Gateway")
            resources = json.loads(z.read("bundle.json"))
    try:
        gateway_inventory(resources, live=live)
    except ValueError as exc:
        print("Bundle Gateway pubblicato non coerente con le funzioni scelte:", exc,
              "— rigenerarlo con le opzioni dell'installazione", flush=True)
        raise


def available(item, expected):
    digest = item.get("digest")
    return (item.get("expired") is False and contract.matches("sha256:"+contract.SHA, digest)
            and expected in (None, digest[7:]))


def deploy_repository():
    return load(REPO/"scripts/a5/laboratorio.json")["deploy"]["repository"]


def first_site_owner():
    return publisher_inputs()["gateway"]["ci"]["repository"].split("/")[0]


def check_contracts(work):
    owner = first_site_owner()
    sources = {}
    for role, (repo, commit, *_) in LOCK["runs"].items():
        sources[role] = work/role
        checkout(owner+"/"+repo, commit, sources[role])
    shared_contracts.check(sources)


def fetch_publishers(cfg, token, *, hosted=False):
    global TOKEN
    github_retry.wait()
    TOKEN = token
    CI.mkdir(parents=True, exist_ok=True)
    try:
        preflight(hosted=hosted, live=cfg.get("meaningVerification", False))
        # The Gateway comes first: its sources build the only local images.
        for role, coords in sorted(LOCK["runs"].items(), key=lambda row: row[0] != "gateway"):
            publisher(cfg, role, *coords)
        shared_contracts.check(cfg["sources"], LOCK["runs"])
        if hosted:
            print("Verifica del bundle Gateway pubblicato per il runner GitHub", flush=True)
            hosted_bundle(cfg)
        else:
            bundle(cfg)
        media_types(cfg)
        etcd = "quay.io/coreos/etcd:v3.5.21"
        docker("pull", "--platform=linux/amd64", etcd, timeout=300)
        cfg["etcd"] = docker("image", "inspect", "-f", "{{.Id}}", etcd)
        storage(cfg)
        snapshot(cfg)
        save(CI/"ci.json", cfg)
    finally:
        TOKEN = ""
