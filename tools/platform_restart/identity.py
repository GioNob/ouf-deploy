"""Read-only interpretation of the privileged executor's two release journals."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import stat
import subprocess

if __package__ == "platform_restart":  # Installed archive or staged operator entry point.
    from module_release.contract import Held as ReleaseHeld
    from module_release.frame import (REVIEWED_PLAN_LABEL, OpenHistory, provenance_labels, release_reviews, request, snapshot,
                                      terminal_baseline, terminal_history, terminal_kind)
else:
    from ..module_release.contract import Held as ReleaseHeld
    from ..module_release.frame import (REVIEWED_PLAN_LABEL, OpenHistory, provenance_labels, release_reviews, request, snapshot,
                                       terminal_baseline, terminal_history, terminal_kind)
from .profile import Held, canonical, custody, require, sha, unique, validate_command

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


def verify_signature(binding, receipt, kind, context, *, required=True):
    signature = receipt.with_suffix(".ed25519")
    present = os.path.lexists(signature)
    field = kind + "Signature"
    context[field] = "unverified" if present else "absent"
    if not present:
        require(not binding or not required, "MODULE_RECEIPT_SIGNATURE_REQUIRED")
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


def module_history(state, journal, module, profile=None):
    if os.path.lexists(journal / (module + ".lock")):
        raise OpenTransaction("module-lock")
    try:
        reviews = release_reviews(state, module, read)
        return terminal_history(state, journal, module, profile["container"] if profile else None, read, reviews,
                                signing_required=bool(profile and profile.get("receiptSigning")))
    except OpenHistory as exc:
        raise OpenTransaction(exc.residue) from None
    except ReleaseHeld as exc:
        if str(exc) == "RELEASE_TRANSACTION_OPEN":
            raise OpenTransaction("approval") from None
        raise Held(str(exc)) from None


def ready_head(state, module, source, plan, receipt):
    tip = read(state / ("module-" + module + ".ready"))
    require(RUN.fullmatch(tip["run"]) and tip["phase"] in ("apply", "migrate") and tip["planSha256"] == source,
            "MODULE_RECEIPT_DRIFT")
    try:
        reviews = release_reviews(state, module, read).get(source, [])
        require(any(run.name == tip["run"] and phase == tip["phase"] for run, phase, _ in reviews),
                "MODULE_APPROVAL_DRIFT")
    except ReleaseHeld as exc:
        raise Held(str(exc)) from None


def module_gate(identity, state, profile, transaction, name, live, docker, context):
    module = identity["module"]
    journal = Path(identity["journalRoot"])
    require(Path(profile["journal"]) == journal and profile["container"] == name, "MODULE_PROFILE_DRIFT")
    plan, path = transaction
    source = path.parent.name
    receipt = read(path)
    kind = terminal_kind(path.stem, receipt)
    returning = kind != "ready"
    context.update(planSha256=source, terminal=path.name)
    binding = identity.get("receiptSigning")
    require((binding or {}).get("publicKey") == profile.get("receiptSigning", {}).get("publicKey"),
            "SIGNATURE_BINDING_CHANGED")
    # T2's reviewed path publishes a signed READY and can produce an unsigned return.
    reviewed_return = kind == "return" and plan.get("createPlanLabel") == REVIEWED_PLAN_LABEL
    verify_signature(binding, path, kind, context, required=not reviewed_return)
    baseline = read(path.parent / "baseline.private.json")
    require(baseline["Name"] == "/" + name, "MODULE_BASELINE_DRIFT")
    if returning:
        cid, image = baseline["Id"], plan["oldImage"]
    else:
        ready_head(state, module, source, plan, receipt)
        cid, image = receipt["successorCid"], plan["ci"]["imageId"]
    require(cid == live["Id"], "RELEASE_CID_MISMATCH")
    require(image == live["Image"], "RELEASE_IMAGE_MISMATCH")
    predecessor = None if "Config" in baseline else docker.release_frame(baseline["Id"])
    try:
        baseline = terminal_baseline(plan, baseline, name, predecessor)
    except ReleaseHeld as exc:
        raise Held(str(exc)) from None
    if returning:
        return baseline["Config"]["Entrypoint"], baseline["Config"]["Cmd"]

    # execute() journals the digest, not the private CREATE body. Rebuild that
    # body with the producer's builder and the CI coordinates of this release.
    candidate = profile["candidate"] if "candidateReview" in plan else None
    approved = request(baseline, image, provenance_labels({**profile, "ci": plan["ci"]}),
                       candidate=candidate, image_defaults=docker.image_defaults(image) if candidate else None)
    require(digest(approved) == plan["requestSha256"], "MODULE_CREATE_DRIFT")
    if "candidateReview" in plan:
        review = plan["candidateReview"]
        require(review["predecessorCmdSha256"] == digest(baseline["Config"]["Cmd"])
                and review["candidateCmdSha256"] == digest(approved["Cmd"]), "RELEASE_COMMAND_MISMATCH")
    return approved["Entrypoint"], approved["Cmd"]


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
        module = identity["source"] == "module-release"
        if module:
            journal = Path(identity["journalRoot"])
            custody(journal, stat.S_ISDIR)
            profile = read(root / "profile.json")["modules"][identity["module"]]
            transaction = module_history(state, journal, identity["module"], profile)
        else:
            for marker in ("forward", "return", "forward-stage", "return-stage"):
                if os.path.lexists(state / marker):
                    raise OpenTransaction(marker)
            cid, image, entry, cmd = semantic_gate(state, name, context)
        require(row is not None, "MISSING_CONTAINER")
        live = docker.release_launch(row["cid"])
        require(live["Name"] == "/" + name and live["Id"] == row["cid"], "RELEASE_CID_MISMATCH")
        if module:
            require(profile["dockerSocket"] == docker.cfg["dockerSocket"], "MODULE_PROFILE_DRIFT")
            entry, cmd = module_gate(identity, state, profile, transaction, name, live, docker, context)
        else:
            policy = read(root / "profile.json")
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
