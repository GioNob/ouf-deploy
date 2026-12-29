"""Read-only interpretation of the privileged executor's two release journals."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import stat
import subprocess

if __package__ == "platform_restart":  # Installed archive or staged operator entry point.
    from module_release.frame import provenance_labels, request, snapshot
else:
    from ..module_release.frame import provenance_labels, request, snapshot
from .profile import HEX, Held, canonical, custody, require, sha, unique, validate_command

RUN = re.compile(r"[1-9][0-9]{0,19}")
SPKI = bytes.fromhex("302a300506032b6570032100")


def digest(value):
    return sha(canonical(value))


def read(path):
    custody(path)
    with path.open("rb") as stream:
        raw = stream.read((8 << 20) + 1)
    require(len(raw) <= 8 << 20, "RELEASE_JOURNAL_INVALID")
    return json.loads(raw, object_pairs_hook=unique)


class OpenTransaction(Held):
    def __init__(self, residue):
        super().__init__("RELEASE_TRANSACTION_OPEN")
        self.residue = residue


@contextmanager
def release_locks(identities):
    """Hold the same installation and dispatch locks as scripts/ouf-a2-executor."""
    with ExitStack() as stack:
        for root in sorted({Path(i["executorRoot"]) for i in identities}):
            import fcntl
            custody(root.parent, stat.S_ISDIR)
            fd = os.open(root.parent, os.O_DIRECTORY)
            stack.callback(os.close, fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                custody(root / "lock")
                lock = stack.enter_context((root / "lock").open("rb"))
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                raise OpenTransaction("executor-lock") from None
        yield


def read_head(path):
    head = read(path)
    if head.get("status") == "PENDING" or head.get("state") == "PENDING":
        raise OpenTransaction(path.name)
    return head


def verify_signature(binding, receipt, returning, context):
    signature = receipt.with_suffix(".ed25519")
    present = os.path.lexists(signature)
    field = "returnSignature" if returning else "readySignature"
    context[field] = "unverified" if present else "absent"
    if not present:
        require(returning or not binding, "MODULE_RECEIPT_SIGNATURE_REQUIRED")
        return
    require(binding, "MODULE_RECEIPT_SIGNER_REQUIRED")
    public, openssl = (Path(binding[key]["path"]) for key in ("publicKey", "openssl"))
    for key, path in (("publicKey", public), ("openssl", openssl)):
        custody(path)
        require(sha(path.read_bytes()) == binding[key]["sha256"], "SIGNATURE_BINDING_CHANGED")
    der = public.read_bytes()
    require(len(der) == len(SPKI) + 32 and der.startswith(SPKI), "MODULE_RECEIPT_PUBLIC_KEY")
    custody(signature)
    custody(receipt)
    require(signature.stat().st_size == 64, "MODULE_RECEIPT_SIGNATURE_INVALID")
    result = subprocess.run([str(openssl), "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                             "-inkey", str(public), "-in", str(receipt), "-sigfile", str(signature)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=10, env={"OPENSSL_CONF": os.devnull})
    require(result.returncode == 0, "MODULE_RECEIPT_SIGNATURE_INVALID")
    context[field] = "verified"


def module_history(state, journal, module):
    """Identify effectful dispatches, including a rollback with no published READY pointer."""
    if os.path.lexists(journal / (module + ".lock")):
        raise OpenTransaction("module-lock")
    transactions = {}
    for directory in journal.iterdir():
        if not HEX.fullmatch(directory.name):
            continue
        if not (directory / "plan.json").is_file():
            raise OpenTransaction("unpublished-plan")
        plan = read(directory / "plan.json")
        if plan["module"] != module:
            continue
        returned = os.path.lexists(directory / "return-intent.json")
        if not returned and os.path.lexists(directory / "return-receipt.json"):
            raise Held("MODULE_RETURN_DRIFT")
        terminal = directory / ("return-receipt.json" if returned else "receipt.json")
        if not terminal.is_file() or read(terminal).get("status") != ("ROLLED_BACK" if returned else "READY"):
            raise OpenTransaction(terminal.name)
        require(digest(plan) == directory.name and plan["operation"] == "module-release",
                "MODULE_RECEIPT_DRIFT")
        transactions[directory.name] = (plan, terminal)
    returns = set()
    represented = set()
    primary_runs = {}
    partial_apply = set()
    for run in state.iterdir():
        if not RUN.fullmatch(run.name):
            continue
        approvals = read(run / "approvals") if (run / "approvals").exists() else []
        origin = run / "plan.review"
        request = read(origin)["request"] if origin.exists() else {}
        for claimed in approvals:
            if claimed in ("apply", "rollback", "migrate") and not (run / (claimed + ".review")).exists():
                if not request or request.get("module") == module:
                    raise OpenTransaction(claimed + ".approval")
        for phase in ("apply", "rollback"):
            path = run / (phase + ".review")
            if not os.path.lexists(path):
                continue
            review = read(path)
            req = review["request"]
            if req.get("operation") != "module-release" or req["module"] != module:
                continue
            require(req["run"] == run.name and req["phase"] == phase and HEX.fullmatch(review["review"])
                    and phase in read(run / "approvals"), "MODULE_APPROVAL_DRIFT")
            source = req["digest"]
            if phase == "apply":
                proposal = read(run / "plan")
                require(source == proposal["planSha256"] == digest(proposal["plan"]), "MODULE_APPROVAL_DRIFT")
                if "sourcePlan" not in proposal["plan"]:
                    primary_runs.setdefault(source, set()).add(run.name)
                source = proposal["plan"].get("sourcePlan", source)
                if not (run / "apply.result").is_file():
                    partial_apply.add(source)
            if source not in transactions:
                raise OpenTransaction(phase + ".review")
            represented.add(source)
            if phase == "rollback":
                if transactions[source][1].name != "return-receipt.json" or not (run / "rollback.result").is_file():
                    raise OpenTransaction("rollback.review")
                require(read(run / "rollback.result") == read(transactions[source][1]), "MODULE_RETURN_DRIFT")
                returns.add(source)
    for source in partial_apply:
        # A return may close the original interrupted apply. A second primary
        # dispatch for that digest with no result is a separate outstanding intent.
        if len(primary_runs.get(source, ())) != 1:
            raise OpenTransaction("apply.review")
    require(represented == transactions.keys() and represented, "MODULE_RELEASE_HISTORY_UNPROVEN")
    for source, (_, terminal) in transactions.items():
        require((source in returns) == (terminal.name == "return-receipt.json"), "MODULE_RETURN_DRIFT")

    # A GitHub run ID orders dispatch creation, not the executor's effects. Only the
    # READY pointer orders forward completions. A return before READY has no pointer:
    # attach it by its baseline CID to the terminal state of that pointer.
    pointer = state / ("module-" + module + ".ready")
    if os.path.lexists(pointer):
        source = read_head(pointer)["planSha256"]
        require(source in transactions, "MODULE_RELEASE_HEAD_DRIFT")
        plan, terminal = transactions[source]
        result = read(terminal)
        active = result["restoredCid"] if source in returns else result["successorCid"]
        if any(s != source and s not in returns and candidate["oldCid"] == active
               for s, (candidate, _) in transactions.items()):
            raise OpenTransaction("ready-pointer")
        interrupted = [s for s in returns if s != source and transactions[s][0]["oldCid"] == active
                       and not (journal / s / "receipt.json").exists()]
        if not interrupted:
            return plan, terminal
        require(source not in returns, "MODULE_RETURN_ORDER_UNPROVEN")
    else:
        if any(s not in returns or (journal / s / "receipt.json").exists() for s in transactions):
            raise OpenTransaction("ready-pointer")
        interrupted = list(returns)
    require(len(interrupted) == 1, "MODULE_RETURN_ORDER_UNPROVEN")
    return transactions[interrupted[0]]


def ready_head(state, module, source, plan, receipt):
    # Same pointer, proposal, reviews and result bindings as ModuleRelease.previous_release (B7).
    tip = read(state / ("module-" + module + ".ready"))
    phase = tip["phase"]
    require(RUN.fullmatch(tip["run"]) and phase in ("apply", "migrate") and tip["planSha256"] == source,
            "MODULE_RECEIPT_DRIFT")
    run = state / tip["run"]
    require(receipt == read(run / (phase + ".result")) and receipt["operation"] == "module-release"
            and receipt["readiness"] == "UP" and receipt["predecessorCid"] == plan["oldCid"]
            and HEX.fullmatch(receipt["successorFrameSha256"]), "MODULE_RECEIPT_DRIFT")
    req = read(run / "apply.review")["request"]
    proposal = read(run / "plan")
    require(req["module"] == module and req["operation"] == "module-release" and req["run"] == run.name
            and req["phase"] == "apply" and req["digest"] == proposal["planSha256"] == digest(proposal["plan"])
            and proposal["plan"].get("sourcePlan", req["digest"]) == source, "MODULE_APPROVAL_DRIFT")
    if phase == "migrate":
        review = read(run / "migrate.review")
        staged = read(run / "apply.result")
        require("migrate" in read(run / "approvals") and HEX.fullmatch(review["review"])
                and staged["status"] == "GATED" and staged["planSha256"] == source
                and staged["migrationSha256"] == receipt["migrationSha256"]
                and review["request"] == {**req, "phase": phase, "digest": staged["migrationSha256"]},
                "MODULE_APPROVAL_DRIFT")


def module_gate(identity, state, profile, transaction, name, live, docker, context):
    module = identity["module"]
    journal = Path(identity["journalRoot"])
    require(Path(profile["journal"]) == journal and profile["container"] == name, "MODULE_PROFILE_DRIFT")
    plan, path = transaction
    source = path.parent.name
    returning = path.name == "return-receipt.json"
    context.update(planSha256=source, terminal=path.name)
    binding = identity.get("receiptSigning")
    require((binding or {}).get("publicKey") == profile.get("receiptSigning", {}).get("publicKey"),
            "SIGNATURE_BINDING_CHANGED")
    verify_signature(binding, path, returning, context)
    receipt = read(path)
    require(receipt["planSha256"] == source, "MODULE_RECEIPT_DRIFT")
    baseline = read(path.parent / "baseline.private.json")
    require(baseline["Id"] == plan["oldCid"] and baseline["Name"] == "/" + name, "MODULE_BASELINE_DRIFT")
    if returning:
        created = path.parent / "created.json"
        candidate = read(created)["cid"] if created.exists() else None
        require(not (path.parent / "create-intent.json").exists() or candidate, "MODULE_RETURN_DRIFT")
        require(receipt["restoredCid"] == baseline["Id"] and receipt["predecessorReadiness"] == "UP"
                and read(path.parent / "return-intent.json") == {"cid": candidate, "planSha256": source},
                "MODULE_RETURN_DRIFT")
        cid, image = baseline["Id"], plan["oldImage"]
    else:
        ready_head(state, module, source, plan, receipt)
        cid, image = receipt["successorCid"], plan["ci"]["imageId"]
    require(cid == live["Id"], "RELEASE_CID_MISMATCH")
    require(image == live["Image"], "RELEASE_IMAGE_MISMATCH")
    if "Config" not in baseline:
        old = docker.release_frame(baseline["Id"])
        require(old["Id"] == baseline["Id"], "MODULE_BASELINE_DRIFT")
        baseline = {**old, **baseline}
    require(baseline["Image"] == plan["oldImage"] and snapshot(baseline) == plan["oldFrameSha256"],
            "MODULE_BASELINE_DRIFT")
    if returning:
        return baseline["Config"]["Entrypoint"], baseline["Config"]["Cmd"]

    # execute() journals the digest, not the private CREATE body. Rebuild that
    # body with the producer's builder and the CI coordinates of this release.
    candidate = profile["candidate"] if "candidateReview" in plan else None
    approved = request(baseline, image, provenance_labels({**profile, "ci": plan["ci"]}),
                       candidate=candidate, image_defaults=docker.image_defaults(image) if candidate else None)
    require(digest(approved) == plan["requestSha256"]
            and read(path.parent / "create-intent.json") == {"requestSha256": plan["requestSha256"]}
            and read(path.parent / "created.json") == {"cid": cid}, "MODULE_CREATE_DRIFT")
    if "candidateReview" in plan:
        review = plan["candidateReview"]
        require(review["predecessorCmdSha256"] == digest(baseline["Config"]["Cmd"])
                and review["candidateCmdSha256"] == digest(approved["Cmd"]), "RELEASE_COMMAND_MISMATCH")
    return approved["Entrypoint"], approved["Cmd"]


def install_approval(state, run, req, plan, stamp, review):
    phases = read(run / "approvals")
    if "windowRun" not in req:
        return "apply" in phases
    require(phases == [] and RUN.fullmatch(req["windowRun"]), "MODULE_APPROVAL_DRIFT")
    parent = state / req["windowRun"]
    module = plan["module"]
    proposal = read(parent / "plan")
    request = proposal["request"]
    records = read(parent / "bootstrap.result")
    claim = read(parent / (module + ".run"))
    return (not (parent/"guard-retirement/returning.json").exists()
            and claim == dict(run=run.name, window=digest(proposal), databases=digest(records),
                          intent=digest({k: v for k, v in req.items() if k not in ("phase", "digest")}))
            and read(state / "d213-active") == dict(run=parent.name, digest=digest(proposal))
            and review == digest(dict(claim=claim, request=req))
            and request["operation"] == "d213-databases" and request["run"] == parent.name
            and request["commit"] == req["commit"] and read(parent / "approvals") == ["apply"]
            and read(parent / "apply.review")["request"] == dict(request, phase="apply", digest=digest(proposal))
            and records["batchSha256"] == proposal["batchSha256"]
            and read(parent / (module + ".plan")) == dict(run=run.name, digest=stamp)
            and plan["generation"]["destination"]["bootstrapReceiptSha256"]
            == digest(records["bootstrapReceipts"][module]))


def install_gate(identity, state, profile, name, live, docker, context):
    """ModuleInstall publishes .installed after READY. Parking never republishes it."""
    module = identity["module"]
    journal = Path(identity["journalRoot"])
    custody(journal, stat.S_ISDIR)
    require(profile["journal"] == str(journal) and profile["container"] == name
            and profile["module"] == module and "install" in profile, "MODULE_PROFILE_DRIFT")
    pointer = state / ("module-" + module + ".installed")
    if not pointer.exists() or os.path.lexists(journal / (module + ".lock")):
        raise OpenTransaction("install-pointer")
    tip = read_head(pointer)
    stamp = tip["planSha256"]
    require(HEX.fullmatch(stamp) and RUN.fullmatch(tip["run"]) and tip["phase"] == "apply",
            "INSTALL_POINTER_DRIFT")
    run, root = state / tip["run"], journal / stamp
    for attempt in state.iterdir():
        if not RUN.fullmatch(attempt.name) or not (attempt / "approvals").exists():
            continue
        for phase in ("apply", "rollback"):
            if phase not in read(attempt / "approvals"):
                continue
            review = attempt / (phase + ".review")
            if not review.exists():
                gateway = attempt / ("gateway." + phase + ".review")
                if gateway.exists() and read(gateway)["request"].get("operation") == "gateway-release":
                    if not (attempt / ("gateway." + phase + ".result")).exists():
                        raise OpenTransaction("gateway." + phase)
                    continue
                origin = attempt / "plan.review"
                if not origin.exists() or read(origin)["request"].get("module") == module:
                    raise OpenTransaction(phase + ".approval")
            elif read(review)["request"].get("module") == module and not (attempt / (phase + ".result")).exists():
                raise OpenTransaction(phase + ".review")
    for folder in journal.iterdir():
        if not HEX.fullmatch(folder.name):
            continue
        if not (folder / "plan.json").exists():
            raise OpenTransaction("install-plan")
        if read(folder / "plan.json")["module"] != module:
            continue
        if folder != root:
            if not (folder / "parked.json").exists():
                raise OpenTransaction("install-history")
        elif any(os.path.lexists(folder / marker) for marker in
                 ("park-intent.json", "parked.json", "failure.json", "install-return.json")):
            raise OpenTransaction("install-return")
    plan = read(root / "plan.json")
    proposal = read(run / "plan")
    review = read(run / "apply.review")
    req = review["request"]
    require(proposal["status"] == "PLANNED" and proposal["plan"] == plan
            and digest(plan) == stamp == proposal["planSha256"] == req["digest"]
            and req["module"] == plan["module"] == module and req["run"] == run.name
            and req["operation"] == plan["operation"] == "module-install"
            and req["phase"] == "apply" and HEX.fullmatch(review["review"])
            and install_approval(state, run, req, plan, stamp, review["review"]), "MODULE_APPROVAL_DRIFT")
    receipt = read(root / "receipt.json")
    cid = live["Id"]
    require(receipt == read(run / "apply.result") and receipt["status"] == "READY"
            and receipt["operation"] == "module-install" and receipt["planSha256"] == stamp
            and receipt["cid"] == cid == read(root / "created.json")["cid"]
            and receipt["imageId"] == live["Image"] == plan["ci"]["imageId"]
            and HEX.fullmatch(receipt["frameSha256"])
            and read(root / "generation.json") == read(root / "signal.json")
            == {"cid": cid, "generation": receipt["frameSha256"]},
            "INSTALL_RECEIPT_DRIFT")
    if module == "mcp" and "generation" in docker.cfg:
        require(read(run / "maintenance.proof") == dict(cid=cid, planSha256=stamp,
                frameSha256=receipt["frameSha256"], status="SUCCEEDED"), "WORKER_PROOF_DRIFT")
    # StartedAt and PID change across boots. CID, CREATE label and launch are immutable.
    found, label, mounts, networks = docker.install_frame(cid)
    require(found == cid and label == stamp, "INSTALL_OWNER_CHANGED")
    binds = profile["install"].get("binds", [])
    require(len(mounts) == len(binds) and
            {(m["Source"], m["Destination"], m["RW"]) for m in mounts if m["Type"] == "bind"}
            == {(b["source"], b["target"], b["mode"] == "rw") for b in binds}, "INSTALL_MOUNT_DRIFT")
    facts = plan["preconditions"]["bindCustody"]
    require(len(facts) == len(binds), "INSTALL_MOUNT_DRIFT")
    for bind, fact in zip(binds, facts):
        path = Path(bind["source"])
        info = path.lstat()
        require(path.resolve() == path and (info.st_dev, info.st_ino) == (fact["dev"], fact["ino"]),
                "INSTALL_MOUNT_DRIFT")
    require(networks.keys() == profile["networks"].keys() == plan["preconditions"]["networks"].keys(),
            "INSTALL_NETWORK_DRIFT")
    for key, endpoint in networks.items():
        wanted = profile["networks"][key]
        aliases = set(wanted["aliases"])
        require((endpoint.get("IPAMConfig") or {}).get("IPv4Address") == wanted["ipv4"]
                and endpoint.get("IPAddress", "") in ("", wanted["ipv4"])
                and set(endpoint.get("Aliases") or []) in (aliases, aliases | {cid[:12]})
                and endpoint.get("NetworkID") in ("", plan["preconditions"]["networks"][key]["NetworkID"]),
                "INSTALL_NETWORK_DRIFT")
    context.update(planSha256=stamp, terminal="receipt.json")
    return live["Config"]["Entrypoint"], profile["gate"]["command"]


def semantic_gate(state, name, context):
    tip = read_head(state / "completed-forward")
    require(RUN.fullmatch(tip["run"]), "CLOSURE_POINTER_DRIFT")
    run = state / tip["run"]
    archive = read(run / "closed-forward")
    require(digest(archive) == tip["archive"] and archive["pointers"]["forward-stage"]["run"] == run.name,
            "CLOSURE_POINTER_DRIFT")
    origin = archive["pointers"]["forward"]
    require(RUN.fullmatch(origin["run"]), "CLOSURE_POINTER_DRIFT")
    plan = read(state / origin["run"] / "plan")
    staged = read(run / "stage")
    result = read(run / "result")
    creation_run = plan.get("createdFrom", plan.get("beforeCreate", origin["run"]))
    require(RUN.fullmatch(creation_run), "CLOSURE_POINTER_DRIFT")
    creation = state / creation_run
    first = read(creation / "plan")
    claim = read(creation / "create.claim")
    created = read(creation / "create.receipt")
    require(claim == {"request": digest(first["request"]), "parent": digest(first)}
            and created["planSha256"] == digest(claim) and staged["cid"] == created["result"],
            "CLOSURE_CREATE_DRIFT")
    for attempt in state.iterdir():
        if not RUN.fullmatch(attempt.name) or not (attempt / "approvals").is_file():
            continue
        approvals = read(attempt / "approvals")
        if "apply" not in approvals or not (attempt / "plan.review").exists():
            continue
        request = read(attempt / "plan.review")["request"]
        if request.get("direction") not in ("forward", "return"):
            continue
        candidate = read(attempt / "plan")
        if candidate["head"] >= archive["head"] and not (attempt / "closed-transaction").exists():
            raise OpenTransaction("apply.approval")
    require(digest(plan) == origin["plan"] and digest(result) == archive["result"]
            and staged["parent"] == digest(read(run / "plan"))
            and archive["head"] == plan["sequence"] == plan["head"] + 1
            and all(result[k] == v for k, v in dict(worker="on", readiness="UP", ingress="VERIFIED",
                                                     probe="C_PROBE_PASSED").items()), "CLOSURE_RESULT_DRIFT")
    require(staged["profile"]["containerName"] == name, "RELEASE_NAME_MISMATCH")
    require(staged["profile"]["image"] == plan["target"]["image"], "CLOSURE_IMAGE_DRIFT")
    context.update(terminal="completed-forward", archiveSha256=tip["archive"], head=archive["head"])
    return staged["cid"], plan["target"]["image"], plan["request"]["Entrypoint"], plan["request"]["Cmd"]


def resolve(gate, name, row, docker, context):
    identity = gate["identity"]
    root = Path(identity["executorRoot"])
    state = root / "state"
    try:
        custody(state, stat.S_ISDIR)
        if "recovery" in docker.cfg:
            gateway = read_head(state / "gateway-head")
            if not gateway or gateway.get("status") != "APPLIED":
                raise OpenTransaction("gateway-head")
        module = identity["source"] in ("module-release", "module-install")
        installing = identity["source"] == "module-install"
        if module and not installing:
            journal = Path(identity["journalRoot"])
            custody(journal, stat.S_ISDIR)
            transaction = module_history(state, journal, identity["module"])
        elif not module:
            for marker in ("forward", "return", "forward-stage", "return-stage"):
                if os.path.lexists(state / marker):
                    raise OpenTransaction(marker)
            cid, image, entry, cmd = semantic_gate(state, name, context)
        require(row is not None, "MISSING_CONTAINER")
        live = docker.release_launch(row["cid"])
        require(live["Name"] == "/" + name and live["Id"] == row["cid"], "RELEASE_CID_MISMATCH")
        policy = read(root / "profile.json")
        if module:
            profile = policy["modules"][identity["module"]]
            require(profile["dockerSocket"] == docker.cfg["dockerSocket"], "MODULE_PROFILE_DRIFT")
            if installing:
                entry, cmd = install_gate(identity, state, profile, name, live, docker, context)
                if "generation" in docker.cfg:
                    probe = next(m["readiness"] for level in docker.cfg["levels"] for m in level["containers"]
                                 if m["containerName"] == name)
                    require("generation" in profile and all(probe.get(key) == profile["readiness"].get(key)
                            for key in ("tls", "port", "path", "acceptStatus", "jsonStatus")), "GENERATION_PROBE_DRIFT")
            else:
                entry, cmd = module_gate(identity, state, profile, transaction, name, live, docker, context)
        else:
            require(policy["socket"] == docker.cfg["dockerSocket"] and policy["originalProfile"]["containerName"] == name,
                    "SEMANTIC_PROFILE_DRIFT")
            require(cid == live["Id"], "RELEASE_CID_MISMATCH")
            require(image == live["Image"], "RELEASE_IMAGE_MISMATCH")
        require(entry == gate["entrypoint"] == live["Config"]["Entrypoint"], "RELEASE_ENTRYPOINT_MISMATCH")
        require(cmd == live["Config"]["Cmd"], "RELEASE_COMMAND_MISMATCH")
        validate_command(cmd)
        context.update(cid=row["cid"], imageId=live["Image"], commandSha256=digest(cmd))
        return dict(entrypoint=entry, command=cmd, imageId=live["Image"])
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError, RecursionError):
        raise Held("RELEASE_JOURNAL_UNVERIFIED") from None
