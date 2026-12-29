"""Solo nel guest laboratorio. Nessuna credenziale GitHub, nessun pull."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zipfile
from urllib.parse import quote

from tools.module_release import contract
from tools.platform_restart import identity
from tools.platform_restart.profile import save

A2 = identity.EXECUTOR
STATE = A2/"state"
TARGETS = ("udp", "ingestion")
BROKEN = "onboarding"
WITNESS = Path("/var/lib/prova977/rilasci.json")


def require(ok):
    if not ok:
        raise ValueError("Prova rilascio")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def derive(source, destination, ci, tag, broken):
    """Preserve every layer. Recompute the Docker and OCI descriptors, including tag."""
    metadata, _ = contract.image_metadata(source, False)
    entry, = json.loads(metadata["manifest.json"])
    old = entry["Config"]
    image = json.loads(metadata[old])
    config = image["config"]
    config["Labels"]["org.opencontainers.image.version"] = "banco-1121"
    if broken:
        # Keep the real TLS probe unchanged. The candidate no longer serves that URL.
        config.setdefault("Env", []).append("MANAGEMENT_ENDPOINTS_WEB_BASEPATH=/banco-1121")
    raw = encode(image)
    prefix = "blobs/sha256/"
    config_id = "sha256:"+sha(raw)
    entry["Config"] = prefix+sha(raw) if old.startswith(prefix) else sha(raw)+".json"
    entry["RepoTags"] = [tag]
    replace = {old: (entry["Config"], raw), "manifest.json": ("manifest.json", encode([entry]))}
    ids = {"sha256:"+sha(metadata[old]): config_id}
    if "index.json" in metadata:
        index = json.loads(metadata["index.json"])
        descriptor, = index["manifests"]
        former = descriptor["digest"]
        path = prefix+former[7:]
        manifest = json.loads(metadata[path])
        manifest["config"].update(digest=config_id, size=len(raw))
        body = encode(manifest)
        ident = ids[former] = "sha256:"+sha(body)
        descriptor.update(digest=ident, size=len(body))
        descriptor.setdefault("annotations", {}).update({
            "io.containerd.image.name": "docker.io/library/"+tag, "org.opencontainers.image.ref.name": tag})
        replace.update({path: (prefix+sha(body), body), "index.json": ("index.json", encode(index))})
    source.seek(0)
    with tarfile.open(fileobj=source, mode="r|gz") as src, tarfile.open(
            destination, "w:gz", compresslevel=1) as dst:
        for member in src:
            if member.name in replace:
                member.name, data = replace.pop(member.name)
                member.size = len(data)
                dst.addfile(member, io.BytesIO(data))
            else:
                dst.addfile(member, src.extractfile(member) if member.isfile() else None)
    require(not replace)
    return ids[ci["imageId"]]


def package(profile, work, number):
    ci, module = profile["ci"], profile["module"]
    inbox = Path(profile["inbox"])
    archive = work/(module+".tar.gz")
    with tempfile.TemporaryFile(dir=work) as source:
        facts = contract.package(profile, source)
        source.seek(0)
        name = "ouf-banco-"+module
        tag = name+":"+facts["testedCommit"]
        ident = derive(source, archive, ci, tag, module == BROKEN)
    with zipfile.ZipFile(inbox/(ci["zipSha256"]+".zip")) as original:
        manifest = json.loads(original.read("manifest.json"))
    with archive.open("rb") as stream:
        pin = contract.checksum(stream)
    # Separate synthetic coordinates. Only the source and tested tree come from CI.
    manifest.update(imageId=ident, imageTag=tag, archiveBytes=archive.stat().st_size,
                    archiveSha256=pin, workflowRunId=str(number), workflowRunAttempt="1",
                    laboratoryBaseSha256=ci["zipSha256"])
    result = work/(module+".zip")
    with zipfile.ZipFile(result, "x") as out:
        out.writestr("manifest.json", encode(manifest))
        out.writestr("SHA256SUMS", pin+"  image.tar.gz\n")
        out.write(archive, "image.tar.gz")
    archive.unlink()
    with result.open("rb") as stream:
        digest = contract.checksum(stream)
    require(digest != ci["zipSha256"] and ident != ci["imageId"])
    result.rename(inbox/(digest+".zip"))
    # The original publisher coordinates must reject the derived artifact.
    try:
        contract.package(dict(profile, ci=dict(ci, zipSha256=digest)))
    except contract.Held as exc:
        require(str(exc) == "CI_PROVENANCE_CHANGED")
    else:
        raise ValueError("Provenienza")
    return dict(ci, imageId=ident, zipSha256=digest, imageName=name,
                runId=number, artifactId=number, runAttempt=1)


def prepare(root, code, nonce):
    work = root/"journal"/("banco-"+nonce)
    work.mkdir(mode=0o700)
    openssl = "/usr/bin/openssl"
    key, public = work/"firma", work/"firma.der"
    subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", key], check=True)
    subprocess.run([openssl, "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public], check=True)
    signer = dict(privateKey=str(key), publicKey=dict(path=str(public), sha256=sha(public.read_bytes())))
    policy = identity.read(A2/"profile.json")
    require("moduleReleases" not in policy and "d213Gateway" in policy)
    releases = policy["moduleReleases"] = {}
    for i, module in enumerate((*TARGETS, BROKEN), 1):
        p = policy["modules"][module]
        require(p["inbox"] == str(root/"inbox") and p["journal"] == str(root/"journal"))
        ci = package(p, work, 10**19+i)
        releases[module] = dict(ci=ci, receiptSigning=signer, rollbackCompatible=True, retainedName=p["container"]+"-prima",
                                failedName=p["container"]+"-respinto")
    target = work/"a2.json"
    save(target, policy)
    cmd = [sys.executable, "-I", "-B", code/"scripts/install-ouf-a2.py"]
    plan = json.loads(subprocess.check_output([*cmd, "plan", target]))
    changes = {path: row["action"] for path, row in plan["files"].items() if row["action"] != "unchanged"}
    require(changes == {str(A2/"profile.json"): "replace"})
    subprocess.run([*cmd, "apply", target, "--plan-sha256", plan["planSha256"]],
                   stdout=subprocess.DEVNULL, check=True)
    require(identity.read(A2/"profile.json") == policy)
    return policy


def synthetic_job(cfg, req):
    """Only the GitHub reader is synthetic. The installed mandate validates every response."""
    owner = cfg["reviewerIds"][0]
    environment = dict(id=cfg["environmentId"], name=cfg["environment"])
    repo = dict(id=cfg["repositoryId"])
    base = "/actions/runs/"+req["run"]
    phase = req["phase"]
    approval = dict(state="approved", user=dict(id=owner, type="User"), environments=[environment])
    return {
        base: dict(id=int(req["run"]), repository=repo, head_repository=repo, run_attempt=1,
                   head_sha=cfg["commit"], head_branch=cfg["branch"], event="workflow_dispatch",
                   status="in_progress", path=".github/workflows/"+req["module"]+"-module-release.yml"),
        base+"/attempts/1/jobs?per_page=100": dict(jobs=[dict(name=phase+" "+req["digest"],
                    runner_name=cfg["runnerName"], status="in_progress")]),
        "/branches/"+quote(cfg["branch"], safe=""): dict(protected=True, commit=dict(sha=cfg["commit"])),
        "/environments/"+quote(cfg["environment"], safe=""): dict(environment, protection_rules=[
            dict(type="required_reviewers", reviewers=[dict(type="User", reviewer=dict(id=owner))])]),
        base+"/approvals": [approval] * ("plan", "apply", "migrate").index(phase),
    }.__getitem__


def dispatch(cfg, req, interrupt=None):
    with identity.release_locks([dict(executorRoot=A2)], exclusive=True):
        entry = runpy.run_path("/usr/local/sbin/ouf-a2")
        require(cfg == entry["complete_policy"](A2))
        reader = synthetic_job(cfg, req)
        if interrupt:
            from module_operation import close_history

            def pause(frame, event, arg):
                if event == "call" and frame.f_code is close_history.__code__:
                    sys.setprofile(None)
                    interrupt()
                    raise ValueError("Taglio mancato")

            sys.setprofile(pause)
        try:
            return entry["dispatch"](req, cfg, STATE, reader)
        finally:
            sys.setprofile(None)


def release(cfg, module, interrupt=None):
    from module_release import operation
    import mandate
    from store import read
    run = str(10**19 + int(contract.digest([cfg["commit"], module, "1121"])[:15], 16))
    req = dict(operation="module-release", module=module, run=run, phase="plan",
               attempt="1", commit=cfg["commit"])
    req["digest"] = mandate.intent(req)
    planned = dispatch(cfg, req)
    spec = cfg["moduleReleases"][module]
    p = cfg["modules"][module]
    require(planned["status"] == "PLANNED" and planned["candidateImageId"] == spec["ci"]["imageId"]
            and planned["predecessorImageId"] == p["ci"]["imageId"])
    stamp = planned["digest"]
    tx = Path(p["journal"])/stamp
    stage = dispatch(cfg, dict(req, phase="apply", digest=stamp))
    require(stage["status"] == "GATED" and stage["databaseReview"]["pending"] == []
            and stage["databaseReview"]["before"] == stage["databaseReview"]["after"])
    candidate = read(tx/"created.json")["cid"]
    target = dict(run=run, phase="migrate", planSha256=stamp)
    try:
        result = dispatch(cfg, dict(req, phase="migrate", digest=stage["digest"]), interrupt)
    except mandate.Held:
        if module != BROKEN:
            raise
        result = read(STATE/run/"migrate.result")
        require(result == read(tx/"receipt.json") and result["status"] == "HELD"
                and result["reason"] == "FLYWAY_OUTCOME_UNCONFIRMED"
                and result["rollback"] == "ROLLED_BACK" and result["successorCid"] == candidate
                and result["predecessorReadyHttp"] == 200 and result["predecessorReadiness"] == "UP")
        rt = operation.Docker(p)
        restored, parked = rt.inspect(p["container"]), rt.inspect(candidate)
        require(restored["Id"] == result["restoredCid"] == result["predecessorCid"]
                and restored["Image"] == p["ci"]["imageId"] and operation.ready(rt, restored, p["readiness"])
                and parked["Name"] == "/"+spec["failedName"] and not parked["State"]["Running"]
                and not parked["NetworkSettings"]["Networks"])
        return target
    require(module != BROKEN and result["status"] == "READY" and result["digest"] == stamp
            and read(STATE/("module-"+module+".ready")) == target)
    return target


def update(root, code, nonce, cut):
    cfg = prepare(root, code, nonce)
    sys.path.insert(0, str(A2/"lib"))
    first, second = TARGETS
    completed = release(cfg, first)

    def publication():
        # Inside migrate, after durable publication, before the final history check
        # and before returning a result to the workflow. No mock of an Engine effect.
        tip = identity.read(STATE/("module-"+second+".ready"))
        require(tip["phase"] == "migrate" and tip["run"] != completed["run"])
        witness = {}
        for module, record in zip(TARGETS, (completed, tip)):
            tx = root/"journal"/record["planSha256"]
            receipt = identity.read(tx/"receipt.json")
            identity.verify_signature(cfg["moduleReleases"][module]["receiptSigning"], tx/"receipt.json", False, {})
            require(receipt == identity.read(STATE/record["run"]/"migrate.result") and receipt["status"] == "READY")
            witness[module] = dict(tip=record, cid=receipt["successorCid"],
                                   image=cfg["moduleReleases"][module]["ci"]["imageId"])
        save(WITNESS, dict(nonce=nonce, targets=witness))
        cut()

    release(cfg, second, publication)
    raise ValueError("Pubblicazione non interrotta")


def verify(profile, nonce, boot, registry):
    from tools.site_health import site
    from tools.module_release import history
    record = identity.read(WITNESS)
    require(record["nonce"] == nonce and set(record["targets"]) == set(TARGETS))
    receipts = Path(profile["receipts"])
    report = identity.read(receipts/("boot-"+uuid.UUID(boot).hex+".json"))
    require(report["bootId"] == boot and report["status"] == "SUCCEEDED"
            and report["planSha256"] == sha(encode(report["plan"])))
    steps = {step["containerName"]: step for step in report["plan"]["steps"]}
    require(report["profileSha256"] == sha(encode(profile)) == report["plan"]["profileSha256"])
    services = site.guardian(profile, report["profileSha256"], site.time.time())
    require(isinstance(services, dict))
    with identity.release_locks([dict(executorRoot=A2)]):
        current = identity.current_generation(profile)["generation"]
        policy = identity.read(A2/"profile.json")
        for module, item in record["targets"].items():
            name = profile["generation"]["roles"][module]
            old = profile["generation"]["active"][name]
            cid, image, tip = item["cid"], item["image"], item["tip"]
            service = services[name]
            step = steps[name]
            row, = [r for r in registry["moduli"] if r["modulo"] == module]
            require(not row["avvisi"] and not row["daGuardare"]
                    and row["inUso"]["versione"] == image[:19] and row["inUso"]["run"] == tip["run"]
                    and any(a["stato"] == history.SUCCESS and a["run"] == tip["run"] for a in row["tentativi"]))
            require(identity.read(STATE/("module-"+module+".ready")) == tip
                    and current["active"][name] == cid != old
                    and current["retained"][policy["moduleReleases"][module]["retainedName"]] == old
                    and image != policy["modules"][module]["ci"]["imageId"]
                    and service["cid"] == cid and service["status"] == "in esecuzione"
                    and step["observation"]["cid"] == cid and step["operation"] == "start"
                    and step["expectedImageId"] == image == policy["moduleReleases"][module]["ci"]["imageId"]
                    and step["release"]["readySignature"] == "verified"
                    and step["release"]["planSha256"] == tip["planSha256"])
            restart = identity.read(receipts/("restart-"+tip["planSha256"]+".json"))
            require(restart["cid"] == cid and restart["planSha256"] == tip["planSha256"]
                    and service["process"].startswith(restart["startedAt"]+":"))
    require(site.releases().level == 0)
    subprocess.run(["ouf-salute", "moduli"], check=True, stdout=subprocess.DEVNULL, timeout=90)
    return current["active"], record["targets"]


def rollback(code):
    sys.path.insert(0, str(A2/"lib"))
    policy = identity.read(A2/"profile.json")
    target = release(policy, BROKEN)
    registry = json.loads(subprocess.check_output([sys.executable, "-I", "-B", code/"scripts/ouf-rilasci", "--json"]))
    row, = [r for r in registry["moduli"] if r["modulo"] == BROKEN]
    require(row["inUso"]["versione"] == policy["modules"][BROKEN]["ci"]["imageId"][:19]
            and any(a["stato"] == "tornato indietro" and a["run"] == target["run"]
                    and a["piano"] == target["planSha256"][:12] and a["motivo"] for a in row["tentativi"]))


def backup(root):
    from scripts.a5 import ripristina as cli
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        key = Path(tmp)/"age"
        subprocess.run(["age-keygen", "-o", key], capture_output=True, check=True)
        recipient = subprocess.check_output(["age-keygen", "-y", key], text=True).strip()
        require(not cli.CONFIG.exists())
        cli.schedule(cli.automatic(root.name, recipient))
        result = cli.run(["salva"])
        folder = cli.ROOT/result["folder"]
        with cli.cold.opened(folder, result["pin"], key) as (data, _):
            cli.host.inventory(data)
            verify_backup(data["catalogue"]["images"], identity.read(A2/"profile.json"),
                          identity.read(WITNESS)["targets"])


def verify_backup(images, policy, targets):
    require(set(targets) == set(TARGETS))
    for module, item in targets.items():
        current = policy["modules"][module]
        require(images[current["container"]] == item["image"] == policy["moduleReleases"][module]["ci"]["imageId"]
                and item["image"] != current["ci"]["imageId"])
    old = policy["modules"][BROKEN]
    require(images[old["container"]] == old["ci"]["imageId"])
