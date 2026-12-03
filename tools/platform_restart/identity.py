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
    """Select the receipt that owns the live module under the boot locks.

    A retained module lock means the producer may still have work to do
    after publishing the terminal JSON. Only consider history once that
    lock has been detached.
    """
    if os.path.lexists(journal / f"{module}.lock"):
        raise OpenTransaction(residue="module-lock")
    container = profile["container"] if profile else None
    signing_required = bool(profile and profile.get("receiptSigning"))
    try:
        # Use the same durable review and receipt rules as the producer,
        # with the boot reader enforcing custody on every journal read.
        reviews = release_reviews(state, module, read)
        return terminal_history(
            state,
            journal,
            module,
            container,
            read,
            reviews,
            signing_required=signing_required,
        )
    except OpenHistory as error:
        raise OpenTransaction(error.residue) from None
    except ReleaseHeld as error:
        if str(error) == "RELEASE_TRANSACTION_OPEN":
            raise OpenTransaction("approval") from None
        raise Held(str(error)) from None


def ready_head(state, module, source, plan, receipt) -> None:
    """Check that the READY pointer selects an approved publishing phase."""
    pointer = read(state / f"module-{module}.ready")
    run_id = pointer["run"]
    phase = pointer["phase"]
    require(
        RUN.fullmatch(run_id)
        and phase in ("apply", "migrate")
        and pointer["planSha256"] == source,
        "MODULE_RECEIPT_DRIFT",
    )
    try:
        review_index = release_reviews(state, module, read)
        selected_reviews = review_index.get(source, [])
        require(
            any(run.name == run_id and approved_phase == phase
                for run, approved_phase, _ in selected_reviews),
            "MODULE_APPROVAL_DRIFT",
        )
    except ReleaseHeld as error:
        raise Held(str(error)) from None


def module_signature(identity, profile, plan, path, kind, context):
    """Require the configured signer for the selected terminal evidence."""
    signer = identity.get("receiptSigning")
    configured_key = profile.get("receiptSigning", {}).get("publicKey")
    require(
        (signer or {}).get("publicKey") == configured_key,
        "SIGNATURE_BINDING_CHANGED",
    )
    # A return from the reviewed T2 producer may predate signed returns.
    # An existing detached signature is still verified in that case.
    legacy_return = (
        kind == "return"
        and plan.get("createPlanLabel") == REVIEWED_PLAN_LABEL
    )
    verify_signature(
        signer,
        path,
        kind,
        context,
        required=not legacy_return,
    )


def module_launch(plan, baseline, profile, image, docker):
    """Rebuild the approved CREATE request without persisting private inputs."""
    reviewed = "candidateReview" in plan
    candidate = profile["candidate"] if reviewed else None
    labels = provenance_labels({**profile, "ci": plan["ci"]})
    defaults = docker.image_defaults(image) if candidate else None
    approved = request(
        baseline,
        image,
        labels,
        candidate=candidate,
        image_defaults=defaults,
    )
    require(
        digest(approved) == plan["requestSha256"],
        "MODULE_CREATE_DRIFT",
    )
    if reviewed:
        commands = plan["candidateReview"]
        require(
            commands["predecessorCmdSha256"] == digest(baseline["Config"]["Cmd"])
            and commands["candidateCmdSha256"] == digest(approved["Cmd"]),
            "RELEASE_COMMAND_MISMATCH",
        )
    entry, command = approved["Entrypoint"], approved["Cmd"]
    return entry, command


def module_gate(identity, state, profile, selected, name, live, docker, context):
    """Bind the selected terminal receipt to the launch command."""
    require(
        Path(profile["journal"]) == Path(identity["journalRoot"])
        and profile["container"] == name,
        "MODULE_PROFILE_DRIFT",
    )
    plan, terminal = selected
    source = terminal.parent.name
    receipt = read(terminal)
    kind = terminal_kind(terminal.stem, receipt)
    context.update(planSha256=source, terminal=terminal.name)
    module_signature(identity, profile, plan, terminal, kind, context)

    saved = read(terminal.parent / "baseline.private.json")
    require(saved["Name"] == f"/{name}", "MODULE_BASELINE_DRIFT")
    if kind == "ready":
        ready_head(state, identity["module"], source, plan, receipt)
        expected_cid = receipt["successorCid"]
        expected_image = plan["ci"]["imageId"]
    elif kind != "ready":
        expected_cid = saved["Id"]
        expected_image = plan["oldImage"]
    require(expected_cid == live["Id"], "RELEASE_CID_MISMATCH")
    require(expected_image == live["Image"], "RELEASE_IMAGE_MISMATCH")

    # Historical records can omit the private launch configuration.
    # In that case bind the saved facts to the retained predecessor.
    predecessor = None
    if "Config" not in saved:
        predecessor = docker.release_frame(saved["Id"])
    try:
        baseline = terminal_baseline(
            plan,
            saved,
            name,
            predecessor,
        )
    except ReleaseHeld as error:
        raise Held(str(error)) from None
    if kind != "ready":
        config = baseline["Config"]
        return config["Entrypoint"], config["Cmd"]
    return module_launch(plan, baseline, profile, expected_image, docker)


def module_transaction(root, state, journal, module):
    """Read the profile and select its history under the same boot locks."""
    profile = read(root / "profile.json")["modules"][module]
    return profile, module_history(state, journal, module, profile)


if __package__ == "platform_restart":
    from module_release.contract import Held as ReleaseHeld
    from module_release.frame import (
        REVIEWED_PLAN_LABEL,
        OpenHistory,
        release_reviews, terminal_baseline,
        terminal_history, terminal_kind,
    )
else:
    from ..module_release.contract import Held as ReleaseHeld
    from ..module_release.frame import (
        REVIEWED_PLAN_LABEL,
        OpenHistory,
        release_reviews, terminal_baseline,
        terminal_history, terminal_kind,
    )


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
            transaction = module_transaction(root, state, journal, identity["module"])
        else:
            for marker in ("forward", "return", "forward-stage", "return-stage"):
                if os.path.lexists(state / marker):
                    raise OpenTransaction(marker)
            cid, image, entry, cmd = semantic_gate(state, name, context)
        require(row is not None, "MISSING_CONTAINER")
        live = docker.release_launch(row["cid"])
        require(live["Name"] == "/" + name and live["Id"] == row["cid"], "RELEASE_CID_MISMATCH")
        policy = transaction[0] if module else read(root / "profile.json")
        if module:
            profile, transaction = policy, transaction[1]
            require(profile["dockerSocket"] == docker.cfg["dockerSocket"], "MODULE_PROFILE_DRIFT")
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
