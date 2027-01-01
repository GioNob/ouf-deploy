"""Solo nel guest laboratorio. Nessuna credenziale GitHub, nessun pull."""
from contextlib import ExitStack, contextmanager
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zipfile
from urllib.parse import quote

from scripts.a5 import diagnostics
from tools.module_release import aggiorna, contract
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


def derive(source, destination, ci, tag, broken, version):
    """Preserve every layer. Recompute the Docker and OCI descriptors, including tag."""
    metadata, _ = contract.image_metadata(source, False)
    entry, = json.loads(metadata["manifest.json"])
    old = entry["Config"]
    image = json.loads(metadata[old])
    config = image["config"]
    config["Labels"]["org.opencontainers.image.version"] = "banco-"+str(version)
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
        name = "ouf-banco-"+module+"-"+str(number)
        tag = name+":"+facts["testedCommit"]
        ident = derive(source, archive, ci, tag, module == BROKEN, number)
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


def prepare(root, code, nonce, modules, revision):
    work = root/"journal"/("banco-"+nonce)
    work.mkdir(mode=0o700, exist_ok=revision > 1)
    policy = identity.read(A2/"profile.json")
    prior = policy.get("moduleReleases", {})
    require(bool(prior) == (revision > 1) and "d213Gateway" in policy)
    # As for a real operator, the private key stays outside every folder that the copies include.
    signer = aggiorna.signing(WITNESS.parent/"firma", root.name)
    for i, module in enumerate(modules, 1):
        p = policy["modules"][module]
        require(p["inbox"] == str(root/"inbox") and p["journal"] == str(root/"journal"))
        ci = package(p, work, 10**19+10*revision+i)
        policy = aggiorna.prepare(policy, module, ci, signer)
    target = work/f"a2-{revision}.json"
    save(target, policy)
    cmd = [sys.executable, "-I", "-B", code/"scripts/install-ouf-a2.py"]

    def install(*args):
        result = subprocess.run([*cmd, *args], capture_output=True)
        diagnostics.check_child(result, a2=True)
        return result.stdout

    plan = json.loads(install("plan", target))
    changes = {path: row["action"] for path, row in plan["files"].items() if row["action"] != "unchanged"}
    require(changes == {str(A2/"profile.json"): "replace"})
    install("apply", target, "--plan-sha256", plan["planSha256"])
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


@contextmanager
def reserved(*, exclusive=False):
    """Like scripts/ouf-a2-executor: a guardian's short control is a wait, never a refusal."""
    with ExitStack() as stack:
        identity.reserve(lambda: stack.enter_context(
            identity.release_locks([dict(executorRoot=A2)], exclusive=exclusive)), wait=True)
        yield


def dispatch(cfg, req, interrupt=None, *, before_pointer=False):
    with reserved(exclusive=True):
        entry = runpy.run_path("/usr/local/sbin/ouf-a2")
        require(cfg == entry["complete_policy"](A2))
        reader = synthetic_job(cfg, req)
        if interrupt:
            from module_operation import close_history, save as publish
            pointer = STATE/("module-"+req["module"]+".ready")

            def pause(frame, event, arg):
                if event != "call":
                    return
                if before_pointer:
                    if frame.f_code is not publish.__code__ or frame.f_locals["path"] != pointer:
                        return
                    require(not pointer.exists())
                    sys.setprofile(None)
                    interrupt(frame.f_locals["value"])
                elif frame.f_code is close_history.__code__:
                    sys.setprofile(None)
                    interrupt()
                else:
                    return
                raise ValueError("Taglio mancato")

            sys.setprofile(pause)
        try:
            return entry["dispatch"](req, cfg, STATE, reader)
        finally:
            sys.setprofile(None)


def release_step(cfg, req, *args, **kwargs):
    # Stessa attesa di .github/scripts/release_review.py:34-50, fuori dai lock.
    # Il mandato verifica la ricevuta .retry e le approvazioni per la stessa richiesta.
    import time
    while True:
        reply = dispatch(cfg, req, *args, **kwargs)
        if reply["status"] == "HELD":
            import mandate
            raise mandate.Held(diagnostics.code(reply.get("reason")))
        if reply["status"] != "RETRY":
            return reply
        if reply.get("automatic") is not True or reply.get("digest") != req["digest"]:
            raise ValueError("RETRY senza ripresa automatica o con impronta diversa dalla richiesta A2")
        time.sleep(15)


def release(cfg, module, interrupt=None, *, before_pointer=False, predecessor=None):
    from module_release import operation
    import mandate
    from store import read
    run = str(10**19 + int(contract.digest([cfg["commit"], module, cfg["moduleReleases"][module]["ci"]["zipSha256"]])[:15], 16))
    req = dict(operation="module-release", module=module, run=run, phase="plan",
               attempt="1", commit=cfg["commit"])
    req["digest"] = mandate.intent(req)
    planned = release_step(cfg, req)
    spec = cfg["moduleReleases"][module]
    p = cfg["modules"][module]
    require(planned["status"] == "PLANNED" and planned["candidateImageId"] == spec["ci"]["imageId"]
            and planned["predecessorImageId"] == (predecessor or p["ci"]["imageId"]))
    stamp = planned["digest"]
    tx = Path(p["journal"])/stamp
    stage = release_step(cfg, dict(req, phase="apply", digest=stamp))
    require(stage["status"] == "GATED" and stage["databaseReview"]["pending"] == []
            and stage["databaseReview"]["before"] == stage["databaseReview"]["after"])
    candidate = read(tx/"created.json")["cid"]
    target = dict(run=run, phase="migrate", planSha256=stamp)
    try:
        result = release_step(cfg, dict(req, phase="migrate", digest=stage["digest"]), interrupt, before_pointer=before_pointer)
    except mandate.Held:
        if module != BROKEN or not (STATE/run/"migrate.result").is_file():
            raise
        result = read(STATE/run/"migrate.result")
        if (result.get("status") != "HELD" or result.get("reason") != "FLYWAY_OUTCOME_UNCONFIRMED"
                or result.get("rollback") != "ROLLED_BACK"):
            raise
        require(result == read(tx/"receipt.json") and result["successorCid"] == candidate
                and result["predecessorReadyHttp"] == 200 and result["predecessorReadiness"] == "UP")
        rt = operation.Docker(p)
        restored, parked = rt.inspect(p["container"]), rt.inspect(candidate)
        require(restored["Id"] == result["restoredCid"] == result["predecessorCid"]
                and restored["Image"] == p["ci"]["imageId"])
        # Il dispatch ha già chiuso il contesto A2. Anche la sonda confronta due frame privati CSV.
        with operation.public_output.scope(p, run, key_path=cfg.get("fingerprintKeyFile")):
            require(operation.ready(rt, restored, p["readiness"]))
        require(parked["Name"] == "/"+spec["failedName"] and not parked["State"]["Running"]
                and not parked["NetworkSettings"]["Networks"])
        return target
    require(module != BROKEN and result["status"] == "READY" and result["digest"] == stamp
            and read(STATE/("module-"+module+".ready")) == target)
    return target


def shape(policy, module):
    """One digest for each part of the signed immutable frame. Names only ever leave the guest."""
    from module_release import operation
    frame = operation.reviewed.frame
    p = policy["modules"][module]
    doc = operation.Docker(p).inspect(p["container"])
    parts = dict(Id=doc["Id"], Name=doc["Name"], Image=doc["Image"], Path=doc["Path"], Args=doc["Args"],
                 Mounts=frame.frame_mounts(doc), Running=doc["State"]["Running"])
    parts.update(("Config"+k, v) for k, v in frame.configuration(doc).items())
    parts.update(("Host"+k, v) for k, v in doc["HostConfig"].items())
    for ep in doc["NetworkSettings"]["Networks"].values():
        for key, value in (("NetId", ep["NetworkID"]), ("NetAddress", ep["IPAddress"]),
                           ("NetAliases", frame.aliases(ep, doc["Id"]))):
            parts.setdefault(key, []).append(value)
    return {k: sha(encode(sorted(v) if k.startswith("Net") else v)) for k, v in parts.items()}


def changed(before, after):
    """The bench prints the position with the exception type, so the type carries the names."""
    names = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
    return type(("Cambiato"+"".join(re.sub("[^A-Za-z]", "", n) for n in names))[:40], (ValueError,), {})


def update(root, code, nonce, cut):
    sys.path.insert(0, str(A2/"lib"))
    first, second = TARGETS
    completed = release(prepare(root, code, nonce, [first], 1), first)
    cfg = prepare(root, code, nonce, [second, BROKEN], 2)

    def publication(tip):
        # The target is the argument to the installed store.save. No pointer yet.
        require(tip["phase"] == "migrate" and tip["run"] != completed["run"])
        witness = {}
        for module, record in zip(TARGETS, (completed, tip)):
            tx = root/"journal"/record["planSha256"]
            receipt = identity.read(tx/"receipt.json")
            identity.verify_signature(cfg["moduleReleases"][module]["receiptSigning"], tx/"receipt.json", False, {})
            require(receipt == identity.read(STATE/record["run"]/"migrate.result") and receipt["status"] == "READY")
            witness[module] = dict(tip=record, cid=receipt["successorCid"],
                                   image=cfg["moduleReleases"][module]["ci"]["imageId"],
                                   shape=shape(cfg, module))
        save(WITNESS, dict(nonce=nonce, targets=witness))
        cut()

    release(cfg, second, publication, before_pointer=True)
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
    # A start resumed in the same boot finds already running what its first attempt started.
    steps = {step["containerName"]: step for step in report["plan"]["steps"]}
    require(report["profileSha256"] == sha(encode(profile)) == report["plan"]["profileSha256"])
    services = site.guardian(profile, report["profileSha256"], site.time.time())
    require(isinstance(services, dict))
    with reserved():
        current = identity.current_generation(profile)["generation"]
        policy = identity.read(A2/"profile.json")
        for module, item in record["targets"].items():
            name = profile["generation"]["roles"][module]
            old = profile["generation"]["active"][name]
            cid, image, tip = item["cid"], item["image"], item["tip"]
            if "previous" in item:
                previous = item["previous"]
                require(current["retained"][previous["name"]] == old
                        and previous["cid"] != cid and previous["image"] != image)
                old = previous["cid"]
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
                    and step["observation"]["cid"] == cid and step["operation"] in ("start", "skip")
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
    with reserved():
        registry = json.loads(subprocess.check_output([sys.executable, "-I", "-B", code/"scripts/ouf-rilasci", "--json"]))
    row, = [r for r in registry["moduli"] if r["modulo"] == BROKEN]
    require(not row["daGuardare"] and not row["avvisi"])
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
        # La chiave temporanea serve solo alla verifica di questa copia.
        cli.install_profile(root.name, recipient, nightly=False)
        result = cli.run(["salva"])
        folder = cli.ROOT/result["folder"]
        with cli.cold.opened(folder, result["pin"], key) as (data, _):
            cli.host.inventory(data)
            if "catalogPair" in data["catalogue"]:
                from tools.ontopia_egress import live
                site = identity.read(root/"inbox/sito.json")
                require(live.TIMER in data["enabled"] and
                        data["catalogue"]["catalogPair"] == cli.host.catalog_pair(site))
            verify_backup(data["catalogue"]["images"], identity.read(A2/"profile.json"),
                          identity.read(WITNESS)["targets"])


def next_release(root, code, nonce, cut):
    """Same VM, after the cold copy has restarted B. Lose the reply for C."""
    sys.path.insert(0, str(A2/"lib"))
    module = TARGETS[0]
    record = identity.read(WITNESS)
    old = record["targets"][module]
    require(record["nonce"] == nonce and "previous" not in old)
    old["name"] = identity.read(A2/"profile.json")["moduleReleases"][module]["retainedName"]
    policy = prepare(root, code, nonce, [module], 3)
    spec = policy["moduleReleases"][module]

    def publication():
        tip = identity.read(STATE/("module-"+module+".ready"))
        tx = root/"journal"/tip["planSha256"]
        plan = identity.read(tx/"plan.json")
        receipt = identity.read(tx/"receipt.json")
        identity.verify_signature(spec["receiptSigning"], tx/"receipt.json", False, {})
        require(tip["run"] != old["tip"]["run"] and tip["phase"] == "migrate"
                and plan["predecessorPlanSha256"] == old["tip"]["planSha256"]
                and plan["oldCid"] == old["cid"] and plan["oldImage"] == old["image"]
                and receipt == identity.read(STATE/tip["run"]/"migrate.result") and receipt["status"] == "READY")
        record["targets"][module] = dict(tip=tip, cid=receipt["successorCid"],
                                        image=spec["ci"]["imageId"], previous=old)
        save(WITNESS, record)
        cut()

    import mandate
    try:
        release(policy, module, publication, predecessor=old["image"])
    except mandate.Held as exc:
        if str(exc).partition(" ")[0] != "PREDECESSOR_CHANGED":
            raise
        raise changed(old["shape"], shape(policy, module))("PREDECESSOR_CHANGED") from None
    raise ValueError("Risposta non interrotta")


def verify_backup(images, policy, targets):
    require(set(targets) == set(TARGETS))
    for module, item in targets.items():
        current = policy["modules"][module]
        require(images[current["container"]] == item["image"] == policy["moduleReleases"][module]["ci"]["imageId"]
                and item["image"] != current["ci"]["imageId"])
    old = policy["modules"][BROKEN]
    require(images[old["container"]] == old["ci"]["imageId"])
