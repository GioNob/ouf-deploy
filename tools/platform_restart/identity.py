"""Read-only interpretation of the privileged executor's two release journals."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

if __package__ == "platform_restart":  # Installed archive or staged operator entry point.
    from module_release.frame import provenance_labels, request, snapshot
else:
    from ..module_release.frame import provenance_labels, request, snapshot
from .profile import HEX, Held, canonical, custody, require, sha, unique, validate_command

RUN = re.compile(r"[1-9][0-9]{0,19}")
EXECUTOR = Path("/opt/ouf-a2")
SPKI = bytes.fromhex("302a300506032b6570032100")


def digest(value):
    return sha(canonical(value))


def read(path):
    custody(path)
    with path.open("rb") as stream:
        raw = stream.read((8 << 20) + 1)
    require(len(raw) <= 8 << 20, "RELEASE_JOURNAL_INVALID")
    return json.loads(raw, object_pairs_hook=unique)


class ReleaseError(Held):
    code = "RELEASE_JOURNAL_UNVERIFIED"

    def __init__(self, residue, source=None, run=None):
        super().__init__(self.code)
        self.residue = residue
        self.source = source
        self.run = run
        self.module = None
        self.container = None

    def describe(self, module, source=None, container=None):
        self.container = container or self.container
        self.module = module
        self.source = self.source or source
        return self

    def __str__(self):
        ref = "piano non identificato"
        if isinstance(self.source, str) and HEX.fullmatch(self.source):
            ref = "piano " + self.source[:12]
        if isinstance(self.run, str) and RUN.fullmatch(self.run):
            ref = "run " + self.run
        reason = {
            "unpublished-plan": "piano incompleto, verificare il journal A2",
            "pointer": "pubblicazione READY in attesa, completare il rilascio con A2",
            "executor-lock": "esecutore A2 occupato, attendere la fine dell’operazione",
            "module-lock": "lock del modulo presente, attendere o riconciliare il rilascio A2",
            "ready-pointer": "puntatore READY non aggiornato, verificare la pubblicazione A2",
            "cid": "CID diverso dalla generazione attesa, riconciliare il rilascio e la fotografia",
            "generation": "processo cambiato, verificare la generazione del modulo",
            "gate": "applicazione ferma al cancello, verificare la migrazione con A2",
            "stage.json": "GATED, completare la migrazione o il ritorno con A2",
            "receipt.json": "ricevuta assente o HELD, riconciliare il rilascio con A2",
            "receipt.ed25519": "firma READY assente, verificare la pubblicazione A2",
            "return-receipt.json": "ritorno incompleto, riconciliare il ritorno con A2",
            "rollback.review": "ritorno senza esito confermato, verificare la run A2",
            "migrate.review": "migrazione senza apply, verificare la run A2",
            "apply.review": "apply senza esito confermato, verificare la run A2",
        }.get("pointer" if self.residue.endswith(".ready") else self.residue, "stato non confermato, verificare profilo e journal A2")
        prefix = f"{self.container} " if self.container else ""
        return f"{prefix}{self.code} - modulo {self.module or 'A2'}, {ref}, {reason}"


class OpenTransaction(ReleaseError):
    code = "RELEASE_TRANSACTION_OPEN"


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
        raise OpenTransaction(path.name, head.get("planSha256"), head.get("run"))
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


def recorded_plan(directory, module):
    """The plan, or what an early receipt proves on its own.

    The first releases without a migration left no plan.json. Their terminal receipt still
    names both generations: enough for an edge of the past, never for the served release.
    """
    source = directory.name
    if (directory / "plan.json").is_file():
        return read(directory / "plan.json")
    receipt = read(directory / "receipt.json") if (directory / "receipt.json").is_file() else {}
    if (receipt.get("status") not in ("READY", "HELD") or receipt.get("operation") != "module-release"
            or receipt.get("planSha256") != source or not HEX.fullmatch(str(receipt.get("predecessorCid")))):
        raise OpenTransaction("unpublished-plan", source)
    return dict(module=module, operation="module-release", oldCid=receipt["predecessorCid"], edgeOnly=True)


def journal_entries(journal, module):
    transactions = {}
    pending = []
    forward = {}
    returned = set()
    for directory in journal.iterdir():
        source = directory.name
        if not HEX.fullmatch(source):
            continue
        plan = recorded_plan(directory, module)
        if plan["module"] != module:
            continue
        returning = os.path.lexists(directory / "return-intent.json")
        terminal = directory / ("return-receipt.json" if returning else "receipt.json")
        if not returning and os.path.lexists(directory / "return-receipt.json"):
            raise Held("MODULE_RETURN_DRIFT")
        result = read(terminal) if terminal.is_file() else {}
        if result.get("status") != ("ROLLED_BACK" if returning else "READY"):
            residue = terminal.name
            if not returning and (result.get("status") == "GATED" or
                                  not result and (directory / "stage.json").is_file()):
                residue = "stage.json"
            if "oldCid" not in plan:
                raise OpenTransaction(residue, source)
            pending.append((plan["oldCid"], OpenTransaction(residue, source)))
        elif returning:
            returned.add(source)
        else:
            forward[source] = result
        require(("edgeOnly" in plan or digest(plan) == source)
                and plan["operation"] == "module-release" and HEX.fullmatch(plan["oldCid"]),
                "MODULE_RECEIPT_DRIFT")
        transactions[source] = plan, terminal
    return transactions, forward, returned, pending


def dispatches(state, module, transactions, forward, returned):
    # authorize() records approvals before the executor dispatches a phase.
    # An approval alone has no effect. Reviews and results bind actual dispatches.
    pending = []
    represented = set()
    returns = set()
    primary_runs = {}
    partial_apply = {}
    for run in state.iterdir():
        if not RUN.fullmatch(run.name):
            continue
        approvals = read(run / "approvals") if os.path.lexists(run / "approvals") else []
        origin = run / "plan.review"
        if os.path.lexists(origin):
            request = read(origin)["request"]
            if request.get("operation") == "module-release" and request.get("module") == module:
                for phase in ("apply", "migrate", "rollback"):
                    if os.path.lexists(run / (phase + ".result")) and not os.path.lexists(run / (phase + ".review")):
                        raise OpenTransaction(phase + ".review", run=run.name)
        if not (run / "apply.review").is_file() and os.path.lexists(run / "migrate.review"):
            migration = read(run / "migrate.review")["request"]
            if migration.get("operation") == "module-release" and migration["module"] == module:
                raise OpenTransaction("migrate.review", run=run.name)
        for phase in ("apply", "rollback"):
            path = run / (phase + ".review")
            if not os.path.lexists(path):
                continue
            review = read(path)
            req = review["request"]
            if req.get("operation") != "module-release" or req["module"] != module:
                continue
            require(req["run"] == run.name and req["phase"] == phase and HEX.fullmatch(review["review"])
                    and phase in approvals, "MODULE_APPROVAL_DRIFT")
            source = req["digest"]
            if phase == "apply":
                proposal = read(run / "plan")
                require(source == proposal["planSha256"] == digest(proposal["plan"]), "MODULE_APPROVAL_DRIFT")
                if "sourcePlan" not in proposal["plan"]:
                    primary_runs.setdefault(source, set()).add(run.name)
                source = proposal["plan"].get("sourcePlan", source)
                if not (run / "apply.result").is_file():
                    partial_apply[source] = run.name
            if source not in transactions:
                if phase == "apply" and "sourcePlan" not in proposal["plan"]:
                    pending.append((proposal["plan"]["oldCid"], OpenTransaction("apply.review", run=run.name)))
                    continue
                raise OpenTransaction(phase + ".review", run=run.name)
            represented.add(source)
            if phase == "rollback":
                if source not in returned or not (run / "rollback.result").is_file():
                    # A rollback acts on the successor, not on the predecessor
                    # that the very same READY has already superseded.
                    base = (forward[source]["successorCid"] if source in forward
                            else transactions[source][0]["oldCid"])
                    pending.append((base, OpenTransaction("rollback.review", run=run.name)))
                    continue
                require(read(run / "rollback.result") == read(transactions[source][1]), "MODULE_RETURN_DRIFT")
                returns.add(source)
    for source, run in partial_apply.items():
        # A second primary dispatch is not closed by the first dispatch's result.
        if source in transactions and len(primary_runs.get(source, ())) != 1:
            base = forward[source]["successorCid"] if source in forward else transactions[source][0]["oldCid"]
            pending.append((base, OpenTransaction("apply.review", run=run)))
    return represented, returns, pending


def ready_ancestors(state, module, transactions, forward, returned, tip):
    """Prove the served release in full, then walk back over the receipts it rests on.

    A past release closed itself with its receipt. Its other documents changed shape over
    time and decide nothing about the present, so an edge asks only for that receipt.
    """
    head = tip["planSha256"] if tip is not None else None
    active = None
    ancestors = set()
    past = set()
    if tip is not None:
        if head not in forward and head not in returned:
            if head in transactions:
                raise OpenTransaction(transactions[head][1].name, head)
            raise Held("MODULE_RELEASE_HEAD_DRIFT")
        plan, terminal = transactions[head]
        require("edgeOnly" not in plan, "MODULE_RELEASE_HISTORY_UNPROVEN")
        ready = read(terminal.parent / "receipt.json")
        ready_head(state, module, head, plan, ready, tip=tip)
        active = plan["oldCid"] if head in returned else ready["successorCid"]
        # A returned candidate is not an edge on the active chain. In particular
        # its oldCid is current again and cannot excuse another HELD on that CID.
        by_successor = {}
        for source, receipt in forward.items():
            successor = receipt["successorCid"]
            require(successor not in by_successor, "MODULE_RELEASE_HISTORY_UNPROVEN")
            by_successor[successor] = source
        cursor = active
        while cursor in by_successor:
            source = by_successor.pop(cursor)
            previous = transactions[source][0]
            if source != head:
                receipt = forward[source]
                require(receipt["planSha256"] == source and receipt["readiness"] == "UP"
                        and receipt["predecessorCid"] == previous["oldCid"]
                        and HEX.fullmatch(receipt["successorCid"]), "MODULE_RELEASE_HISTORY_UNPROVEN")
                past.add(source)
            cursor = previous["oldCid"]
            require(cursor != active and cursor not in ancestors, "MODULE_RELEASE_HISTORY_UNPROVEN")
            ancestors.add(cursor)
        if by_successor:
            raise OpenTransaction("ready-pointer", next(iter(by_successor.values())))
    elif forward:
        raise OpenTransaction("ready-pointer", next(iter(forward)))
    return active, ancestors, past


def module_history(state, journal, module, *, allow_empty=False, cid=None, context=None):
    """Prove the published generation, then follow its READY predecessors backwards."""
    lock = journal / (module + ".lock")
    if os.path.lexists(lock):
        owner = lock / "owner.json"
        source = read(owner).get("planSha256") if owner.is_file() else None
        if isinstance(source, str) and HEX.fullmatch(source):
            directory = journal / source
            if os.path.lexists(directory / "return-intent.json"):
                raise OpenTransaction("return-receipt.json", source)
            if (directory / "stage.json").is_file() and not os.path.lexists(directory / "receipt.json"):
                raise OpenTransaction("stage.json", source)
        raise OpenTransaction("module-lock", source)

    pointer = state / ("module-" + module + ".ready")
    tip = read_head(pointer) if os.path.lexists(pointer) else None
    head = tip["planSha256"] if tip is not None else None
    if tip is not None:
        require(HEX.fullmatch(head), "MODULE_RELEASE_HEAD_DRIFT")
        if context is not None:
            context.update(planSha256=head)

    transactions, forward, returned, pending = journal_entries(journal, module)
    represented, returns, incomplete = dispatches(state, module, transactions, forward, returned)
    active, ancestors, past = ready_ancestors(state, module, transactions, forward, returned, tip)
    for base, error in pending + incomplete:
        if base not in ancestors:
            raise error
    if allow_empty and not transactions and tip is None:
        return None
    require(represented and transactions.keys() <= represented | past, "MODULE_RELEASE_HISTORY_UNPROVEN")
    require(returns == returned, "MODULE_RETURN_DRIFT")

    # A completed return of an interrupted apply may have no forward receipt.
    interrupted = [s for s in returned if s != head and not (journal / s / "receipt.json").exists()
                   and transactions[s][0]["oldCid"] not in ancestors]
    if interrupted:
        require(len(interrupted) == 1 and head not in returned, "MODULE_RETURN_ORDER_UNPROVEN")
        source, = interrupted
        require(tip is None or transactions[source][0]["oldCid"] == active, "MODULE_RETURN_ORDER_UNPROVEN")
    else:
        if tip is None:
            raise OpenTransaction("ready-pointer")
        source = head
    plan, terminal = transactions[source]
    if context is not None:
        context.update(planSha256=source)
    if source in returned:
        check_return(plan, terminal)
    expected = plan["oldCid"] if source in returned else forward[source]["successorCid"]
    if cid is not None and cid != expected:
        raise OpenTransaction("cid", source)
    return plan, terminal


def check_return(plan, path):
    source = path.parent.name
    receipt = read(path)
    created = path.parent / "created.json"
    candidate = read(created)["cid"] if created.exists() else None
    require(not (path.parent / "create-intent.json").exists() or candidate, "MODULE_RETURN_DRIFT")
    require(receipt["planSha256"] == source and receipt["restoredCid"] == plan["oldCid"]
            and receipt["predecessorReadiness"] == "UP"
            and read(path.parent / "return-intent.json") == {"cid": candidate, "planSha256": source},
            "MODULE_RETURN_DRIFT")


def ready_head(state, module, source, plan, receipt, *, tip=None):
    # Same pointer, proposal, reviews and result bindings as ModuleRelease.previous_release (B7).
    if tip is None:
        tip = read(state / ("module-" + module + ".ready"))
    phase = tip["phase"]
    require(RUN.fullmatch(tip["run"]) and phase in ("apply", "migrate") and tip["planSha256"] == source,
            "MODULE_RECEIPT_DRIFT")
    run = state / tip["run"]
    require(receipt == read(run / (phase + ".result")) and receipt["operation"] == "module-release"
            and receipt["status"] == "READY" and receipt["planSha256"] == source
            and HEX.fullmatch(receipt["successorCid"]) and receipt["successorCid"] != plan["oldCid"]
            and receipt["readiness"] == "UP" and receipt["predecessorCid"] == plan["oldCid"]
            and HEX.fullmatch(receipt["successorFrameSha256"]), "MODULE_RECEIPT_DRIFT")
    apply = read(run / "apply.review")
    require("apply" in read(run / "approvals") and HEX.fullmatch(apply["review"]), "MODULE_APPROVAL_DRIFT")
    req = apply["request"]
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


def module_gate(identity, profile, transaction, name, live, docker, context):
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
        cid, image = baseline["Id"], plan["oldImage"]
    else:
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


def check_semantic_attempts(state, head=None):
    for attempt in state.iterdir():
        if not RUN.fullmatch(attempt.name) or not (attempt / "approvals").is_file():
            continue
        approvals = read(attempt / "approvals")
        if "apply" not in approvals or not (attempt / "plan.review").exists():
            continue
        request = read(attempt / "plan.review")["request"]
        if request.get("direction") not in ("forward", "return"):
            continue
        if (head is None or read(attempt / "plan")["head"] >= head) and not (attempt / "closed-transaction").exists():
            raise OpenTransaction("apply.approval", run=attempt.name)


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
    check_semantic_attempts(state, archive["head"])
    require(digest(plan) == origin["plan"] and digest(result) == archive["result"]
            and staged["parent"] == digest(read(run / "plan"))
            and archive["head"] == plan["sequence"] == plan["head"] + 1
            and all(result[k] == v for k, v in dict(worker="on", readiness="UP", ingress="VERIFIED",
                                                     probe="C_PROBE_PASSED").items()), "CLOSURE_RESULT_DRIFT")
    require(staged["profile"]["containerName"] == name, "RELEASE_NAME_MISMATCH")
    require(staged["profile"]["image"] == plan["target"]["image"], "CLOSURE_IMAGE_DRIFT")
    context.update(terminal="completed-forward", archiveSha256=tip["archive"], head=archive["head"])
    return staged["cid"], plan["target"]["image"], plan["request"]["Entrypoint"], plan["request"]["Cmd"]


def semantic_idle(state):
    for marker in ("forward", "return", "forward-stage", "return-stage"):
        if os.path.lexists(state / marker):
            raise OpenTransaction(marker)


def check_release(module, name, cid, context):
    """Power already pins the launch frame. Check the owner's journals under release_locks."""
    state = EXECUTOR / "state"
    custody(state, stat.S_ISDIR)
    if module == "semantic":
        semantic_idle(state)
        if os.path.lexists(state / "completed-forward"):
            expected, *_ = semantic_gate(state, name, context)
            if cid != expected:
                raise OpenTransaction("cid")
        else:
            check_semantic_attempts(state)
        return
    profile = read(EXECUTOR / "profile.json")["modules"][module]
    require(profile["container"] == name, "MODULE_PROFILE_DRIFT")
    journal = Path(profile["journal"])
    require(journal.is_absolute(), "MODULE_PROFILE_DRIFT")
    custody(journal, stat.S_ISDIR)
    transaction = module_history(state, journal, module, allow_empty=True, cid=cid, context=context)
    if transaction:
        _, terminal = transaction
        if terminal.name == "receipt.json":
            # A2 publishes the ready pointer before issuing the detached receipt.
            if "receiptSigning" in profile:
                signature = terminal.with_suffix(".ed25519")
                if not signature.is_file():
                    raise OpenTransaction("receipt.ed25519")
                custody(signature)
                require(signature.stat().st_size == 64, "MODULE_RECEIPT_SIGNATURE_INVALID")


@contextmanager
def idle_releases(modules):
    # Do not translate failures of the protected operation into journal errors.
    module = ", ".join(sorted(m for m, _, _ in modules))
    proofs = {}
    context = {}
    with ExitStack() as stack:
        try:
            if modules:
                stack.enter_context(release_locks([dict(executorRoot=EXECUTOR)]))
            for module, name, cid in modules:
                context = proofs[name] = {}
                check_release(module, name, cid, context)
        except OpenTransaction as error:
            raise error.describe(module, context.get("planSha256")) from None
        except (Held, OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            raise ReleaseError("journal").describe(module, context.get("planSha256")) from None
        yield proofs


def check_application(docker, row, gate, deadline, module, context, *, owned=False):
    if not row["running"]:
        return
    step = dict(containerName=row["name"], observation=row)
    generation, status = docker.gate_state(step, gate, deadline)
    if generation[0] != row["startedAt"] or "pid" in row and generation[1] != row["pid"]:
        raise OpenTransaction("generation").describe(module, context.get("planSha256"), row["name"])
    if status != "application" and not (owned and status in ("armed", "arming")):
        raise OpenTransaction("gate").describe(module, context.get("planSha256"), row["name"])


def resolve(gate, name, row, docker, context, *, locked=False):
    binding = gate["identity"]
    owner = binding.get("module", "semantic")
    try:
        with ExitStack() as stack:
            if not locked:
                stack.enter_context(release_locks([binding]))
            return resolve_locked(gate, name, row, docker, context)
    except OpenTransaction as error:
        raise error.describe(owner, context.get("planSha256")) from None


def resolve_locked(gate, name, row, docker, context):
    identity = gate["identity"]
    root = Path(identity["executorRoot"])
    state = root / "state"
    try:
        custody(state, stat.S_ISDIR)
        module = identity["source"] == "module-release"
        if module:
            journal = Path(identity["journalRoot"])
            custody(journal, stat.S_ISDIR)
            transaction = module_history(state, journal, identity["module"],
                                         cid=row["cid"] if row else None, context=context)
        else:
            semantic_idle(state)
            cid, image, entry, cmd = semantic_gate(state, name, context)
        require(row is not None, "MISSING_CONTAINER")
        live = docker.release_launch(row["cid"])
        require(live["Name"] == "/" + name and live["Id"] == row["cid"], "RELEASE_CID_MISMATCH")
        policy = read(root / "profile.json")
        if module:
            profile = policy["modules"][identity["module"]]
            require(profile["dockerSocket"] == docker.cfg["dockerSocket"], "MODULE_PROFILE_DRIFT")
            entry, cmd = module_gate(identity, profile, transaction, name, live, docker, context)
        else:
            require(policy["socket"] == docker.cfg["dockerSocket"] and policy["originalProfile"]["containerName"] == name,
                    "SEMANTIC_PROFILE_DRIFT")
            require(cid == live["Id"], "RELEASE_CID_MISMATCH")
            require(image == live["Image"], "RELEASE_IMAGE_MISMATCH")
        require(entry == gate["entrypoint"] == live["Config"]["Entrypoint"], "RELEASE_ENTRYPOINT_MISMATCH")
        require(cmd == live["Config"]["Cmd"], "RELEASE_COMMAND_MISMATCH")
        validate_command(cmd)
        context.update(cid=row["cid"], imageId=live["Image"], commandSha256=digest(cmd))
        launch = dict(entrypoint=entry, command=cmd, imageId=live["Image"])
        check_application(docker, row, launch, time.monotonic() + 30, identity.get("module", "semantic"), context)
        return launch
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError, RecursionError):
        raise Held("RELEASE_JOURNAL_UNVERIFIED") from None
