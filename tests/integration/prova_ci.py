"""Inputs for the disposable GitHub runner. Never forward subprocess output."""
from collections import Counter
from functools import cache
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

import prova_generale as lab
from tools.module_release import contract, provenance

LOCK = lab.load(lab.HERE/"prova-generale.json")
CI = Path("/lab/ci")
TOKEN = os.environ.pop("GH_TOKEN", "")


def http_exit(status):
    return 75 if status in (408, 429) or 500 <= status < 600 else 2


def pin(name, observed, expected):
    lab.require(contract.matches(contract.SHA, observed) and expected in (None, observed), "digest")
    print(name, observed, flush=True)
    return observed


def request(url, target=None, *, public=False):
    import requests
    headers = {"Authorization": "Bearer "+TOKEN} if not public and url.startswith("https://api.github.com/") else {}
    try:
        with requests.get(url, headers=headers, timeout=(15, 90), stream=True) as response:
            status = response.status_code
            if status == 403 and (response.headers.get("X-RateLimit-Remaining") == "0" or "Retry-After" in response.headers):
                raise TimeoutError
            if headers and status in (401, 403, 404):
                return request(url, target, public=True)
            if status != 200:
                print("HTTP", status, flush=True)
                raise SystemExit(http_exit(status))
            if target is None:
                return response.json()
            with target.open("wb") as stream:
                for chunk in response.iter_content(1 << 20):
                    stream.write(chunk)
    except requests.RequestException:
        raise TimeoutError from None


def download(repo, run, artifact, name, expected):
    expiry = artifact["expires_at"]
    lab.require(re.fullmatch(r"[0-9T:Z.+-]+", expiry), "expiry")
    print(name, "scadenza UTC", expiry, flush=True)
    if artifact["expired"]:
        print(name, "SCADUTO, serve una nuova run qualificata")
        raise SystemExit(2)
    digest = artifact["digest"]
    lab.require(digest.startswith("sha256:"), "GitHub digest")
    sha = pin(name, digest[7:], expected)
    dest = CI/(sha+".zip")
    if not dest.exists():
        tmp = dest.with_suffix(".part")
        request(f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact['id']}/zip", tmp)
        lab.require(lab.ontopia.file_hash(tmp) == sha, "ZIP")
        tmp.replace(dest)
    lab.require(lab.ontopia.file_hash(dest) == sha, "ZIP")
    link = CI/(name+".zip")
    if not link.exists():
        os.link(dest, link)
    lab.require(link.samefile(dest), "artifact changed")
    return dest


def checkout(repo, commit, dest):
    if not (dest/".git").exists():
        lab.run("git", "init", "-q", dest)
    git = ("git", "-C", dest)
    if not (dest/".git/FETCH_HEAD").exists() or subprocess.run(
            [*git, "cat-file", "-e", commit], capture_output=True).returncode:
        fetch = subprocess.run([*git, "fetch", "--depth=1", "--no-tags", "https://github.com/"+repo+".git", commit],
                               capture_output=True, timeout=600)
        if fetch.returncode:
            raise TimeoutError
    lab.run(*git, "checkout", "--detach", commit)
    lab.require(lab.run(*git, "rev-parse", "HEAD") == commit, "HEAD")
    return lab.run(*git, "rev-parse", "HEAD^{tree}")


def image(ci, name, dest, get):
    with zipfile.ZipFile(dest) as z:
        if name == "mcp":
            ci.update(publisherCommit=z.read("source-commit.txt").decode().strip(), imageName="ouf-mcp",
                      tag="ci", imageId=z.read("image-id.txt").decode().strip())
        else:
            manifest = json.loads(z.read("manifest.json"))
            ci.update(imageName=manifest["imageTag"].split(":")[0], imageId=manifest["imageId"])
    selected = provenance.select_artifact(ci, ci["runId"], ci["artifactId"], get, artifact_prefix=ci["artifactPrefix"])
    lab.require(selected["zipSha256"] == ci["zipSha256"], "publisher")
    with tempfile.TemporaryFile() as archive:
        facts = contract.package(dict(ci=ci, inbox=str(CI)), archive, transport=True,
                                 migrations_field="flywayMigrations" if name == "semantic" else None)
        provenance.verify_tested_tree(selected, facts, get)
        if name == "mcp":
            ci["transportSha256"] = facts["transportSha256"]
        if name == "semantic":
            lab.d213.java_rows(archive, lab.MODULES[name][-1], "classpath:db/migration", facts["migrations"],
                               (CI/"semantic.jar").write_bytes)
        archive.seek(0)
        lab.run("docker", "load", stdin=archive, timeout=300)
    ident = lab.docker("image", "inspect", "-f", "{{.Id}}", facts["imageTag"])
    lab.require(ident in facts["verifiedImageIds"], "Docker store")
    ci["imageId"] = ident


def publisher(cfg, role, repo, commit, run, prefix, *extra):
    repo = "GioNob/"+repo
    print(role, commit, run, flush=True)
    src = Path(cfg["sources"][role])
    tree = checkout(repo, commit, src)

    @cache
    def get(path):
        return request("https://api.github.com/repos/"+repo+path)

    meta = get(f"/actions/runs/{run}")
    # The PR may have newer commits. The run and its branch identify the pinned one.
    pr, = [p for p in get("/commits/"+commit+"/pulls") if p["head"]["ref"] == meta["head_branch"]]
    artifacts = get(f"/actions/runs/{run}/artifacts?per_page=100")["artifacts"]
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
            lab.require(selected["zipSha256"] == path.stem, "evidence")
            cfg["modules"]["mcp"]["evidenceSha256"] = path.stem
            continue
        if key == "m8":
            # The artifact ID identifies the authority image. The local bundle has no GitHub ID.
            cfg["gateway"]["ci"].update(common)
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
    import yaml
    src = Path(cfg["sources"]["gateway"])
    ci = cfg["gateway"]["ci"]
    with tempfile.TemporaryDirectory() as work:
        lab.run(sys.executable, "-B", "-m", "tools.gateway_release_bundle", "--output", work,
                "--workflow-path", ".github/workflows/ci.yml", "--run-id", str(ci["runId"]),
                *LOCK["gatewayOptions"], cwd=src)
        path = CI/"gateway.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name in ("SHA256SUMS", "bundle.json", "manifest.json"):
                archive.writestr(zipfile.ZipInfo(name), (Path(work)/name).read_bytes())
        ci["zipSha256"] = pin("gateway", lab.ontopia.file_hash(path), LOCK["sha256"]["gateway"])
    key = "gateway.managedUploadMediaTypes"
    cfg["gateway"]["values"][key] = yaml.safe_load((src/"config/environments/dev.yaml").read_bytes())["values"][key]


def storage(cfg):
    lock = lab.load(lab.REPO/LOCK["seaweed"])
    run = lock["qualification"]["runId"]
    repo = "GioNob/ouf-deploy"
    producer = lock["producerArtifact"]
    print("SeaweedFS scadenza registrata", producer["expiresAt"], flush=True)
    art = request(f"https://api.github.com/repos/{repo}/actions/artifacts/{producer['id']}")
    lab.require(art["id"] == producer["id"] and art["workflow_run"]["id"] == run
                and art["name"] == f"seaweedfs-452-generation33-candidate-image-{run}", "SeaweedFS")
    path = download(repo, run, art, "seaweed", producer["digest"][7:])
    with zipfile.ZipFile(path) as archive, tempfile.TemporaryFile() as tar:
        member, = [n for n in archive.namelist() if Path(n).name == "runtime.docker.tar"]
        with archive.open(member) as stream:
            pin("runtime.docker.tar", contract.checksum(stream, tar), lock["image"]["dockerArchiveSha256"])
        tar.seek(0)
        lab.run("docker", "load", stdin=tar)
    cfg["weed"] = lab.weed_image()
    pg = LOCK["sha256"]["postgres"]
    if pg is None:
        raw = lab.run("docker", "buildx", "imagetools", "inspect", "postgis/postgis:17-3.5")
        pg = re.search(r"(?m)^Digest:\s+sha256:([a-f0-9]{64})$", raw)[1]
    refs = dict(LOCK["images"], postgres="postgis/postgis@sha256:"+pin("postgres", pg, LOCK["sha256"]["postgres"]))
    for key, ref in refs.items():
        lab.require(re.fullmatch(r"[\w./-]+@sha256:[a-f0-9]{64}", ref), "registry digest")
        print(key, ref, flush=True)
        lab.docker("pull", "--platform=linux/amd64", ref, timeout=300)
        cfg[key] = lab.docker("image", "inspect", "-f", "{{.Id}}", ref)


def snapshot(cfg):
    repo, commit = LOCK["ontopia"]
    target = Path(cfg["snapshot"])
    if not target.exists():
        src = Path("/lab/ontopia")
        checkout(repo, commit, src)
        with tempfile.TemporaryDirectory(dir="/lab") as work:
            stage = Path(work)/"snapshot"
            lab.run("java", "-Xmx4g", "-Dloader.main=it.comune.trieste.ouf.semantic.adapters.discovery.OntopiaSnapshotBuilder",
                    "-cp", CI/"semantic.jar", "org.springframework.boot.loader.launch.PropertiesLauncher",
                    src, stage, timeout=1200)
            shutil.copyfile(src/"LICENSE.md", stage/"LICENSE")
            stage.rename(target)
    policy = lab.ontopia.inventory(target)
    lab.require(policy["commit"] == commit, "OntoPiA")
    pin("snapshot", policy["manifestSha256"], LOCK["sha256"]["snapshot"])
    namespace = lab.ontopia.ONTO+"CLV/"
    term = namespace+"Address"
    policy.update(decisionRef="lab/D-180", namespaces=[namespace, lab.ontopia.ONTO+"TI/", lab.ontopia.CITIES],
                  schemes=[lab.ontopia.CITIES], terms=[term, namespace+"fullAddress", namespace+"hasCity", namespace+"postCode"],
                  search=dict(kind="CLASS", intent="Address", iri=term))
    lab.save(CI/"policy.json", policy)


def collect():
    CI.mkdir(parents=True, exist_ok=True)
    cfg = lab.template()
    for role, coords in LOCK["runs"].items():
        publisher(cfg, role, *coords)
    bundle(cfg)
    storage(cfg)
    snapshot(cfg)
    lab.save(CI/"ci.json", cfg)


EVENT = re.compile(r"\b(?:ERROR|FATAL|WARN|PANIC|OutOfMemoryError|Permission denied|Connection refused|timeout|"
                   r"SSLHandshakeException|UnknownHostException|PSQLException|BeanCreationException|"
                   r"FlywayException|AccessDeniedException|NoSuchFileException|PKIX|BindException)\b")


# Code identifiers only: never the message, which may quote a setting.
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\S+ ")
CAUSE = re.compile(r"^[ \t]*Caused by: ([\w.$]+)(?:: ([^\r\n]*))?\r?$", re.M)
BEAN = re.compile(r"creating bean with name '([A-Za-z0-9_$.]{1,120})'")
FUNCTION = re.compile(r"CONFIGURATION_INVALID function=(AGENT_REQUESTS|PREVIEW_PAGES|FILE_STORAGE|ROW_CHANNEL|CURRENT_RIGHTS)\b")
SAFE_BEANS = set("""
    dataSource flyway flywayInitializer entityManagerFactory jwtDecoder memoryGuard
    codelistStorageWorker mappingInstallation gatewayReadReceiptVerifier ingestionJwtDecoder
    codelistStorage codelistIndexCache mappingServiceIdentity executionGatewayClient publicationGatewayClient
    managedFileContentInspector managedFileService managedFilePickerPage rowSemantic installationConfigurationService
    iamSecurityConfiguration semanticIamSecurityConfiguration semanticProposalReceiptVerifier rowModelOutbox
    rowModelRemoteConfiguration rowModelGatewayClient codelistV2Identities semanticJwtDecoder
    publishedRuntimeConfiguration udpIamSecurityConfiguration udpJwtDecoder csvIdentities
""".split())
SAFE_CLASSES = set("""
    java.lang.IllegalArgumentException java.lang.IllegalStateException java.io.IOException
    java.nio.file.NoSuchFileException java.nio.file.AccessDeniedException java.net.UnknownHostException
    java.net.ConnectException javax.net.ssl.SSLHandshakeException org.postgresql.util.PSQLException
    org.flywaydb.core.api.FlywayException org.flywaydb.core.api.exception.FlywayValidateException
    org.springframework.beans.factory.BeanCreationException org.springframework.beans.factory.UnsatisfiedDependencyException
    org.springframework.boot.context.properties.bind.BindException
""".split())
SAFE_CODES = set("""
    ING_MAPPING_BUNDLE_INVALID ING_MAPPING_TOKEN_DIRECTORY_MISSING ING_MAPPING_TOKEN_DIRECTORY_DENIED
    INGESTION_IAM_BINDING_REQUIRED INGESTION_READ_OWNER_KEY_REQUIRED INGESTION_READ_OWNER_KEY_UNAVAILABLE
    INGESTION_READ_INSTALLATION_BINDINGS_REQUIRED ING_CODELIST_MEMORY_INVALID ING_CODELIST_PAGE_READS_INVALID
    ING_ACTIVATION_GATEWAY_INVALID ING_EXECUTION_GATEWAY_INVALID
    ONB_CONFIGURATION_INVALID INSTALLATION_CONFIGURATION_INVALID CSV_INSTALL_CONFIGURATION CSV_READER_BINDING_MISMATCH
    ROW_MODEL_REMOTE_CONFIGURATION ROW_MODEL_CALLBACK_CONFIGURATION CSV_KEY_FILE CSV_KEY_SIZE
    CODELIST_V2_CONFIGURATION CODELIST_IDENTITY_CONFIGURATION ONTOPIA_NOT_VERIFIED ONTOPIA_PIN_CHANGED
    DISCOVERY_CAPACITY_CONFIG_INVALID INVALID_OPEN_DATA_RULE SERVICE_IDENTITY INDEX_CACHE_LIMIT
""".split())
# Go's slog emits a fixed message plus a separate (potentially private) error.
MCP_STARTUP = {
    "database connection failed": ("database", "MCP_DATABASE_CONNECTION_FAILED"),
    "database migration failed": ("database", "MCP_DATABASE_MIGRATION_FAILED"),
    "manifest load failed": ("manifest", "MCP_MANIFEST_LOAD_FAILED"),
    "workload identity initialization failed": ("workloadIdentity", "MCP_WORKLOAD_IDENTITY_FAILED"),
    "authorization policy bundle client initialization failed": ("policyBundle", "MCP_POLICY_CLIENT_FAILED"),
    "Gateway client initialization failed": ("gatewayClient", "MCP_GATEWAY_CLIENT_FAILED"),
    "fingerprint key initialization failed": ("fingerprintKey", "MCP_FINGERPRINT_KEY_FAILED"),
    "batch mandate installation failed": ("batchMandate", "MCP_BATCH_MANDATE_INSTALLATION_FAILED"),
    "kernel initialization failed": ("kernel", "MCP_KERNEL_INITIALIZATION_FAILED"),
}


def startup_failure(trace, beans, causes):
    names = [name for name in BEAN.findall(trace) if name in SAFE_BEANS]
    chain = CAUSE.findall(trace)
    beans.update(names)
    causes.update(cls for cls, _ in chain if cls in SAFE_CLASSES)
    if names and chain:
        cls = chain[-1][0]
        code = next((msg for _, msg in reversed(chain) if msg in SAFE_CODES), "UNKNOWN")
        return dict(bean=names[-1], rootClass=cls if cls in SAFE_CLASSES else "UNKNOWN", code=code)


def startup_events(lines):
    # Docker prefixes each physical line, including frames of plain Spring traces.
    plain = []
    for line in lines.splitlines():
        raw = STAMP.sub("", line)
        if raw.lstrip().startswith("{"):
            if plain:
                yield dict(stack_trace="\n".join(plain))
                plain = []
            try:
                event = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if isinstance(event, dict):
                yield event
        else:
            if plain and not raw.startswith((" ", "\t", "Caused by:", "...")):
                yield dict(stack_trace="\n".join(plain))
                plain = []
            plain.append(raw)
    if plain:
        yield dict(stack_trace="\n".join(plain))


def safe_logs(lines, role=None):
    events = []
    trust = failure = None
    beans, causes = set(), set()
    for event in startup_events(lines):
        trace = event.get("stack_trace")
        if isinstance(trace, str):
            failure = startup_failure(trace, beans, causes) or failure
        if role == "mcp" and event.get("level") == "ERROR" and isinstance(event.get("msg"), str):
            match = MCP_STARTUP.get(event["msg"])
            if match:
                failure = dict(bean=match[0], rootClass="UNKNOWN", code=match[1])
    for line in lines.splitlines():
        if "NOTE: Picked up JDK_JAVA_OPTIONS:" in line or "Picked up _JAVA_OPTIONS:" in line:
            # Only the last launcher/VM notice. Never publish option values.
            options = line.split()
            store = "/storage/truststore.p12" if role in lab.sea.g.ROLES else "/trust/cacerts"
            trust = dict(path=f"-Djavax.net.ssl.trustStore={store}" in options,
                         pkcs12="-Djavax.net.ssl.trustStoreType=PKCS12" in options,
                         password=any(o.startswith("-Djavax.net.ssl.trustStorePassword=")
                                      and o.partition("=")[2] for o in options))
        codes = EVENT.findall(line)
        if codes:
            stamp = re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", line)
            events.append(dict(time=stamp[0] if stamp else None, codes=codes[:8]))
    return dict(counts=dict(Counter(EVENT.findall(lines))), events=events[-40:], labTruststore=trust,
                causes=sorted(causes)[:20], beans=sorted(beans)[:20], startupFailure=failure,
                functions=sorted(set(FUNCTION.findall(lines))))


def container_logs(cid, *, since=None):
    # Diagnostics are a tail. A privacy check needs both streams since before upload.
    scope = ["--tail", "500"] if since is None else ["--since", str(since)]
    return subprocess.run(["/usr/bin/docker", "--host", "unix://"+lab.SOCKET,
                           "logs", "--timestamps", *scope, cid], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=15)


def diagnostics():
    # Allowlist only. Even exception messages and container names may contain credentials.
    rows = []
    for cid in lab.docker("ps", "-aq").splitlines():
        try:
            name, state, restarts = json.loads(lab.docker("inspect", "-f",
                                                          "[{{json .Name}},{{json .State}},{{.RestartCount}}]", cid))
            role = name.removeprefix("/ouf-lab-csv732-").removeprefix("old-")
            if role not in (*lab.MODULES, "pg", "gateway", "public", "iam", "m8"):
                role = "seaweedfs" if name == "/ouf-lab-csv732" else "other"
            logs = container_logs(cid)
            rows.append(dict(cid=cid[:12], role=role, running=bool(state["Running"]), exit=int(state["ExitCode"]),
                             oom=bool(state["OOMKilled"]), restarts=int(restarts), logAvailable=not logs.returncode,
                             logs=safe_logs(logs.stdout.decode(errors="replace"), role)))
            failure = rows[-1]["logs"]["startupFailure"]
            if failure:
                print("startupFailure", role, json.dumps(failure, sort_keys=True))
        except (OSError, subprocess.TimeoutExpired):
            rows.append(dict(cid=cid[:12], unavailable=True))
    try:
        root = lab.lab_root("csv732")
        rows.append(dict(readiness=lab.readiness(root, root/"created")))
    except Exception as exc:
        rows.append(dict(readiness=type(exc).__name__))
    Path("/lab/status.json").write_text(json.dumps(rows, indent=2))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        {"collect": collect, "logs": diagnostics}[sys.argv[1]]()
    except (TimeoutError, subprocess.TimeoutExpired, ConnectionError):
        sys.exit(75)
    except Exception as exc:
        import traceback
        for frame in traceback.extract_tb(exc.__traceback__)[-4:]:
            print(Path(frame.filename).name, frame.lineno, type(exc).__name__)
        sys.exit(2)
