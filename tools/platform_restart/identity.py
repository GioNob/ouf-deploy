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
    from module_release import history, messages, public_output
    from module_release.frame import provenance_labels, request, snapshot
else:
    from ..module_release import history, messages, public_output
    from ..module_release.frame import provenance_labels, request, snapshot
from .profile import HEX, Held, canonical, custody, require, sha, unique, validate_command

RUN = re.compile(r"[1-9][0-9]{0,19}")
EXECUTOR = Path("/opt/ouf-a2")
RECEIPTS = Path("/var/lib/ouf-platform/receipts")
LOCK_WAIT = 120
RESTORE = history.RESTORE
MACHINE = history.MACHINE
TLS_STATE = Path("/var/lib")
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
            "install-pointer": "installazione non pubblicata, verificare la ricevuta e il puntatore A2",
            "install-return": "isolamento in corso, completare il ritorno con A2",
            "unpublished-plan": "piano incompleto, verificare il journal A2",
            "pointer": "pubblicazione READY in attesa, completare il rilascio con A2",
            "executor-lock": "esecutore A2 occupato, attendere la fine dell’operazione",
            "tls-read": "lettura TLS temporaneamente indisponibile, riprovare",
            "module-lock": "lock del modulo presente, attendere o riconciliare il rilascio A2",
            "ready-pointer": "puntatore READY non aggiornato, verificare la pubblicazione A2",
            "cid": "CID diverso dalla generazione attesa, riconciliare il rilascio e la fotografia",
            "generation": "processo cambiato, verificare la generazione del modulo",
            "gateway-head": "attendere il completamento del Gateway con A2",
            "gateway-status": "verificare lo stato del Gateway con A2",
            "restarting": "applicazione in ripartenza, attendere",
            "gate": "applicazione ferma al cancello, verificare la migrazione con A2",
            "stage.json": "GATED, completare la migrazione o il ritorno con A2",
            "receipt.json": "ricevuta assente o HELD, riconciliare il rilascio con A2",
            "receipt.ed25519": "firma READY assente, verificare la pubblicazione A2",
            "return-receipt.json": "ritorno incompleto, riconciliare il ritorno con A2",
            "rollback.review": "ritorno senza esito confermato, verificare la run A2",
            "migrate.review": "migrazione senza apply, verificare la run A2",
            "apply.review": "apply senza esito confermato, verificare la run A2",
        }.get("pointer" if self.residue.endswith((".ready", ".installed")) else self.residue, "stato non confermato, verificare profilo e journal A2")
        prefix = f"{self.container} " if self.container else ""
        return f"{prefix}{self.code} - modulo {self.module or 'A2'}, {ref}, {reason}"


class OpenTransaction(ReleaseError):
    code = "RELEASE_TRANSACTION_OPEN"


def reserve(acquire, *, wait, timeout=LOCK_WAIT, clock=None, sleep=None):
    """Retry only acquisition. Each failed attempt must release its partial locks."""
    if not wait:
        return acquire()
    clock = clock or time.monotonic
    sleep = sleep or time.sleep
    deadline = clock() + timeout
    while True:
        try:
            return acquire()
        except (BlockingIOError, OpenTransaction) as error:
            if isinstance(error, OpenTransaction) and error.residue != "executor-lock":
                raise
            remaining = deadline - clock()
            if remaining <= 0:
                raise
            sleep(min(1, remaining))


@contextmanager
def release_locks(identities, *, exclusive=False):
    """Hold the same installation and dispatch locks as scripts/ouf-a2-executor."""
    with ExitStack() as stack:
        descriptors = {}
        for root in sorted({Path(i["executorRoot"]) for i in identities}):
            import fcntl
            custody(root.parent, stat.S_ISDIR)
            fd = os.open(root.parent, os.O_DIRECTORY)
            stack.callback(os.close, fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                custody(root / "lock")
                inherited = os.environ.get("OUF_COPY_EXECUTOR_FD") if root == EXECUTOR else None
                if inherited is None:
                    lock = stack.enter_context((root / "lock").open("rb")).fileno()
                else:
                    lock = int(inherited)
                    require(os.path.samestat(os.fstat(lock), (root/"lock").stat()), "EXECUTOR_LOCK_CHANGED")
                # flock belongs to the open file description. Never downgrade the
                # inherited exclusive lock when the child plans a stop.
                mode = fcntl.LOCK_EX if exclusive or inherited is not None else fcntl.LOCK_SH
                fcntl.flock(lock, mode | fcntl.LOCK_NB)
                descriptors[root] = lock
            except BlockingIOError:
                raise OpenTransaction("executor-lock") from None
        yield descriptors


@contextmanager
def maintenance_lock(*, site=False):
    """The A5 executor owns the inode. Standalone tools also run before installation."""
    with ExitStack() as stack:
        receipts = RECEIPTS
        if site:
            import fcntl
            custody(receipts, stat.S_ISDIR)
            fd = os.open(receipts, os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if site or os.path.lexists(receipts):
            try:
                locks = stack.enter_context(release_locks([dict(executorRoot=EXECUTOR)], exclusive=True))
            except OpenTransaction as error:
                if error.residue != "executor-lock":
                    raise
                raise BlockingIOError("Manutenzione A5 non disponibile") from None
        yield (fd, locks[EXECUTOR]) if site else None


def read_head(path):
    head = read(path)
    # GatewayRelease.finish_restoration publishes the parent, including JSON null
    # when the first transition was compensated. It never authorizes a start.
    if head is None and path.name == "gateway-head":
        raise OpenTransaction(path.name)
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
    try:
        transitions = history.receipt_transitions(RESTORE, MACHINE, read)
        binding = history.receipt_binding(binding, transitions, RESTORE.parent/"ouf-receipt-keys", receipt.parent.name)
    except history.Held as error:
        raise Held(str(error)) from None
    public = Path(binding["publicKey"]["path"])
    custody(public)
    der = history.read_public(public.read_bytes)
    require(sha(der) == binding["publicKey"]["sha256"], "SIGNATURE_BINDING_CHANGED")
    # Power uses the executor's system verifier. A dynamic profile additionally
    # pins its own verifier by digest. Neither reader opens the signing key.
    openssl = Path(binding["openssl"]["path"]) if "openssl" in binding else Path("/usr/bin/openssl")
    custody(openssl)
    if "openssl" in binding:
        require(sha(openssl.read_bytes()) == binding["openssl"]["sha256"], "SIGNATURE_BINDING_CHANGED")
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


def ready_head(state, module, source, plan, receipt, *, tip=None):
    try:
        history.ready_head(state, module, source, plan, receipt, read, tip=tip)
    except history.Held as error:
        raise Held(str(error)) from None


def module_history(state, journal, module, *, allow_empty=False, cid=None, context=None, ancestors=None):
    try:
        result = history.classify(state, journal, module, read, cid=cid)
    except history.Held as error:
        raise Held(str(error)) from None
    if context is not None and result.head:
        context.update(planSha256=result.head)
    if result.problems:
        raise OpenTransaction(*result.problems[0])
    if not result.head and allow_empty:
        return None
    require(result.head, "MODULE_RELEASE_HISTORY_UNPROVEN")
    if ancestors is not None:
        ancestors.update(result.plans[key]["oldCid"][:12] for key, status in result.states.items()
                         if status == history.SUCCESS and result.plans[key]["operation"] == history.RELEASE)
    return result.plans[result.head], journal / result.head / result.terminal


def module_gate(identity, profile, transaction, name, live, docker, context):
    journal = Path(identity["journalRoot"])
    require(Path(profile["journal"]) == journal and profile["container"] == name, "MODULE_PROFILE_DRIFT")
    plan, path = transaction
    require(plan["operation"] == "module-release", "MODULE_PROFILE_DRIFT")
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


def install_approval(state, run, req, plan, stamp, review):
    return history.install_approval(state, run, req, plan, stamp, review, read)


def restored_mounts(module, stamp, binds, facts):
    """Rebind to the physical identities recorded at the A5 destination."""
    if not binds or not os.path.lexists(RESTORE):
        return facts
    journal = read(RESTORE)
    pin, machine, _ = journal["binding"]
    record = journal["mounts"][module]
    require("mounts" in journal["done"] and HEX.fullmatch(pin) and machine == sha(MACHINE.read_bytes())
            and record["source"] == digest([pin, machine, stamp, binds, facts])
            and len(record["physical"]) == len(facts), "INSTALL_MOUNT_DRIFT")
    return [dict(fact, dev=dev, ino=ino) for fact, (dev, ino) in zip(facts, record["physical"])]


def installed_mounts(profile, stamp, facts, *, destination=False):
    """Keep A5 bound to the original plan. Project only the site's two public TLS files."""
    section = profile["install"]
    binds = section.get("binds", [])
    local = facts if destination else restored_mounts(profile["module"], stamp, binds, facts)
    roots = section.get("bindRoots", [])
    if "generation" not in profile or len(roots) != 1:
        return binds, local
    root = Path(roots[0])
    ca = root/"ca.pem"
    store = root/"truststore"
    tls = {i: Path(b["source"]) for i, b in enumerate(binds)
           if b["mode"] == "ro" and "sha256" in b and Path(b["source"]) in (ca, store)}
    if ca not in tls.values() or not os.path.lexists(root/"machine.json"):
        return binds, local
    machine = read(root/"machine.json")
    generation = machine["generation"]
    require(re.fullmatch("[a-z][a-z0-9-]{0,40}", generation) and machine["root"] == str(root),
            "INSTALL_MOUNT_DRIFT")
    journal = TLS_STATE/("ouf-"+generation+"-tls")/"giornale.json"
    if not os.path.lexists(journal):
        return binds, local
    log = read(journal)
    if "caSha256" not in log and "old" not in log["items"].get("ca", {}):
        return binds, local
    from tools.cert_autorenew import trust
    for path in (ca, store, root/"tls.json"):
        custody(path)
    pins = machine["files"]
    require(all(binds[i]["sha256"] == pins[path.name] for i, path in tls.items()), "INSTALL_MOUNT_DRIFT")
    table_pin = read(root/"journal/servizi.json")["done"]["certificati"]
    current = {path: (path.lstat(), sha(trust.read(path))) for path in (ca, store)}
    try:
        trust.verify_site(root, generation, table_pin, pins["ca.pem"], log, folder=journal.parent)
    except (ValueError, KeyError, TypeError, FileNotFoundError) as error:
        if read(journal) != log:
            raise TimeoutError from error
        raise Held("INSTALL_MOUNT_DRIFT") from None
    if read(journal) != log:
        raise TimeoutError
    binds, local = list(binds), list(local)
    for i, path in tls.items():
        info, pin = current[path]
        binds[i] = dict(binds[i], sha256=pin)
        local[i] = dict(local[i], dev=info.st_dev, ino=info.st_ino)
    return binds, local


def pending_install(state, journal, module, stamp, cid):
    """Project the existing READY through the same checks as publication, without writing it."""
    try:
        prior = history.classify(state, journal, module, read)
        candidate = history.unpublished(prior)
        require(not prior.head and not prior.warnings and candidate and candidate[0] == stamp
                and candidate[2] == "apply", "INSTALL_POINTER_DRIFT")
        run = state/candidate[1]
        tip = dict(run=run.name, phase="apply", planSha256=stamp)
        receipt = read(journal/stamp/"receipt.json")
        require(receipt["cid"] == cid and "windowRun" in read(run/"apply.review")["request"]
                and not os.path.lexists(run/"apply.held"), "INSTALL_POINTER_DRIFT")
        history.preview(state, prior, module, run/"apply.result", receipt, state/("module-"+module+".installed"), tip)
        return tip
    except history.Held as error:
        raise Held(str(error)) from None


def installed_version(state, profile, live, release_label, context, *, generation, pending=None, ancestors=None):
    """Resolve the installed module under the caller's A2 lock, including automatic returns."""
    module, journal = profile["module"], Path(profile["journal"])
    custody(journal, stat.S_ISDIR)
    if pending:
        installed = pending_install(state, journal, module, pending, live["Id"])
        plan, terminal = read(journal/pending/"plan.json"), journal/pending/"receipt.json"
    else:
        plan, terminal = module_history(state, journal, module, cid=live["Id"], context=context, ancestors=ancestors)
        installed = read(state / ("module-" + module + ".installed"))
    stamp = terminal.parent.name
    receipt = read(terminal)
    cid = live["Id"]
    released = plan["operation"] == history.RELEASE
    if released:
        policy = read(state.parent / "profile.json")
        require(generation and module in policy.get("moduleReleases", {})
                and terminal.name == "receipt.json" and "custody" in plan
                and receipt["successorCid"] == cid and live["Image"] == plan["ci"]["imageId"]
                and read(terminal.parent / "created.json") == {"cid": cid}
                and release_label(cid) == stamp, "MODULE_CREATE_DRIFT")
        check_publication(publication_profile(policy, module), plan, terminal, state, module, cid, context)
        # The descendant inherits the original sealed mounts, networks and command.
        original = installed["planSha256"]
        require(HEX.fullmatch(original), "INSTALL_POINTER_DRIFT")
        plan = read(journal / original / "plan.json")
        require(digest(plan) == original and plan["operation"] == history.INSTALL, "INSTALL_POINTER_DRIFT")
        try:
            history.install_head(state, module, journal/original, installed, plan,
                                 read(journal/original/"receipt.json"), read)
        except history.Held as error:
            raise Held(str(error)) from None
    else:
        require(plan["operation"] == history.INSTALL and installed["planSha256"] == stamp,
                "INSTALL_POINTER_DRIFT")
        require(receipt["imageId"] == live["Image"], "INSTALL_RECEIPT_DRIFT")
        run = state / installed["run"]
        if generation and module == "mcp" and (
                not pending or os.path.lexists(run/"apply.result") or os.path.lexists(run/"maintenance.proof")):
            require(read(run / "maintenance.proof") == dict(cid=cid, planSha256=stamp,
                    frameSha256=receipt["frameSha256"], status="SUCCEEDED"), "WORKER_PROOF_DRIFT")
    return plan, installed, stamp, receipt


def install_gate(identity, state, profile, name, live, docker, context):
    """ModuleInstall publishes .installed after READY. Parking never republishes it."""
    module = identity["module"]
    journal = Path(identity["journalRoot"])
    require(profile["journal"] == str(journal) and profile["container"] == name
            and profile["module"] == module and "install" in profile, "MODULE_PROFILE_DRIFT")
    ancestors = set()
    pending = docker.cfg.get("unpublished", {}).get(module)
    plan, installed, stamp, receipt = installed_version(
        state, profile, live, lambda cid: docker.release_label(cid), context,
        generation="generation" in docker.cfg, pending=pending, ancestors=ancestors)
    cid, run = live["Id"], state / installed["run"]
    released = receipt["operation"] == history.RELEASE
    if pending or docker.cfg.get("beforeAvvio"):
        request = read(run/"apply.review")["request"]
        require("windowRun" in request and not released, "MODULE_APPROVAL_DRIFT")
        parent = state/request["windowRun"]
        require(not history.return_started(journal/stamp)
                and not any(os.path.lexists(parent/"guard-retirement"/file) for file in
                            ("returning.json", "restoring.json", "restored.json")), "MODULE_RETURN_STARTED")
        policy = read(state.parent/"profile.json")
        try:
            with public_output.scope(profile, key_path=policy.get("fingerprintKeyFile")):
                require(plan["profileSha256"] == public_output.profile_binding(profile, plan)
                        and receipt["imageId"] == profile["ci"]["imageId"]
                        and receipt["readyHttp"] in profile["readiness"]["acceptStatus"], "INSTALL_RECEIPT_DRIFT")
        except history.Held as error:
            raise Held(str(error)) from None
    if docker.cfg.get("beforeAvvio"):
        require(module == "onboarding" and read(parent/"plan")["gateway"]["parent"] is None
                and not any(os.path.lexists(parent/file) for file in ("gateway.binding", "semantic.run"))
                and not any(state.glob("*/gateway.apply.result")), "GATEWAY_AVVIO_REQUIRED")
    # StartedAt and PID change across boots. CID, CREATE label and launch are immutable.
    found, label, mounts, networks = docker.install_frame(cid)
    require(found == cid and label == installed["planSha256"], "INSTALL_OWNER_CHANGED")
    try:
        history.install_materials(profile, plan, installed["planSha256"], cid, mounts, networks,
                                  ancestors=ancestors, physical=installed_mounts if "generation" in docker.cfg else None)
    except TimeoutError:
        raise OpenTransaction("tls-read") from None
    except history.Held as error:
        raise Held(str(error)) from None
    context.update(planSha256=stamp, terminal="receipt.json")
    return live["Config"]["Entrypoint"], profile["gate"]["command"]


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


def publication_profile(policy, module):
    profile = policy["modules"][module]
    spec = policy.get("moduleReleases", {}).get(module)
    return dict(profile, receiptSigning=spec["receiptSigning"]) if spec else profile


def current_generation(cfg):
    """Under A2 locks, derive the active and parked CIDs from the sealed install.

    Never change profile.json or learn identities from Docker names. Every
    replacement must descend from the installation and have a signed READY.
    """
    from copy import deepcopy
    result = deepcopy(cfg)
    generation = result["generation"]
    active, parked = generation["active"], generation["retained"]
    policies = {}
    try:
        for level in result["levels"]:
            for item in level["containers"]:
                identity = item.get("gate", {}).get("identity", {})
                if identity.get("source") != "module-install":
                    continue
                root = Path(identity["executorRoot"])
                module, name = identity["module"], item["containerName"]
                if root not in policies:
                    policies[root] = read(root / "profile.json")
                policy = policies[root]
                if module not in policy.get("moduleReleases", {}):
                    continue
                profile = publication_profile(policy, module)
                state, journal = root / "state", Path(identity["journalRoot"])
                require(profile["journal"] == str(journal) and profile["container"] == name,
                        "MODULE_PROFILE_DRIFT")
                h = history.classify(state, journal, module, read)
                if h.problems:
                    raise OpenTransaction(*h.problems[0])
                tip = read(state / ("module-" + module + ".installed"))
                source = tip["planSha256"]
                require(HEX.fullmatch(source) and not h.warnings and h.head and h.active,
                        "MODULE_RELEASE_HISTORY_UNPROVEN")
                history.install_head(state, module, journal / source, tip, h.plans[source], h.results[source], read)
                require(h.results[source]["cid"] == active[name]
                        and h.results[source]["imageId"] == profile["ci"]["imageId"], "INSTALL_POINTER_DRIFT")
                for stamp, status in h.states.items():
                    plan = h.plans[stamp]
                    if plan["operation"] != history.RELEASE or status in (history.CLEAN, history.WAITING):
                        continue
                    receipt = h.results[stamp]
                    require(plan["oldCid"] != active[name] or plan["oldImage"] == profile["ci"]["imageId"],
                            "INSTALL_POINTER_DRIFT")
                    if status == history.SUCCESS:
                        check_publication(profile, plan, journal / stamp / "receipt.json",
                                          state, module, receipt["successorCid"], {})
                        label, cid = plan["custody"]["retainedName"], plan["oldCid"]
                    else:
                        require(status in (history.RETURN, history.SUPERSEDED)
                                and receipt.get("rollback") == "ROLLED_BACK", "MODULE_RETURN_DRIFT")
                        label, cid = plan["custody"]["failedName"], receipt["successorCid"]
                    require(label not in active and label not in parked and HEX.fullmatch(cid),
                            "GENERATION_IDENTITY")
                    parked[label] = cid
                active[name] = h.active
        ids = [*active.values(), *parked.values()]
        require(len(ids) == len(set(ids)), "GENERATION_IDENTITY")
        result["governedElsewhere"] = sorted(set(cfg["governedElsewhere"]) | parked.keys())
        return result
    except (history.Held, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as error:
        raise journal_error(error) from None


def check_publication(profile, plan, terminal, state, module, cid, context):
    if plan["operation"] == "module-install":
        if module == "mcp" and "generation" in profile:
            tip = read(state / "module-mcp.installed")
            require(read(state / tip["run"] / "maintenance.proof") == dict(cid=cid,
                    planSha256=terminal.parent.name, frameSha256=read(terminal)["frameSha256"],
                    status="SUCCEEDED"), "WORKER_PROOF_DRIFT")
        return
    if terminal.name == "receipt.json" and "receiptSigning" in profile:
        if not terminal.with_suffix(".ed25519").is_file():
            raise OpenTransaction("receipt.ed25519", terminal.parent.name)
        verify_signature(profile["receiptSigning"], terminal, False, context)


def check_release(module, name, cid, context):
    """Power already pins the launch frame. Check the owner's journals under release_locks."""
    state = EXECUTOR / "state"
    custody(state, stat.S_ISDIR)
    policy = read(EXECUTOR / "profile.json")
    if module == "semantic" and module not in policy.get("modules", {}):
        semantic_idle(state)
        if os.path.lexists(state / "completed-forward"):
            expected, *_ = semantic_gate(state, name, context)
            if cid != expected:
                raise OpenTransaction("cid")
        else:
            check_semantic_attempts(state)
        return
    profile = publication_profile(policy, module)
    require(profile["container"] == name, "MODULE_PROFILE_DRIFT")
    journal = Path(profile["journal"])
    require(journal.is_absolute(), "MODULE_PROFILE_DRIFT")
    custody(journal, stat.S_ISDIR)
    transaction = module_history(state, journal, module, allow_empty=True, cid=cid, context=context)
    if transaction:
        check_publication(profile, *transaction, state, module, cid, context)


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
        except (Held, OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, subprocess.SubprocessError):
            raise ReleaseError("journal").describe(module, context.get("planSha256")) from None
        yield proofs


def check_application(docker, row, gate, deadline, module, context, *, owned=False):
    if not row["running"]:
        return
    step = dict(containerName=row["name"], observation=row)
    from .docker import GateHeld
    try:
        generation, status = docker.gate_state(step, gate, deadline)
    except GateHeld as error:
        if error.detail in ("PROCESS_UNAVAILABLE", "RUNNING_GENERATION_UNVERIFIED"):
            raise OpenTransaction("generation") from None
        raise
    if generation[0] != row["startedAt"] or "pid" in row and generation[1] != row["pid"]:
        raise OpenTransaction("generation").describe(module, context.get("planSha256"), row["name"])
    if status == "restarting" and module == "semantic" and context.get("recovering") and callable(owned):
        # Already admitted, between JVMs. A failed candidate can stay here
        # indefinitely. Only its exact D-229 start witness permits recovery.
        stamp = context["planSha256"]
        if HEX.fullmatch(stamp) and read(Path(docker.cfg["receipts"])/("restart-"+stamp+".json")) == dict(
                cid=row["cid"], planSha256=stamp, startedAt=generation[0], pid=generation[1]):
            return
    if status == "restarting":
        raise OpenTransaction("restarting").describe(module, context.get("planSha256"), row["name"])
    if status in ("armed", "arming") and callable(owned):
        owned = owned(gate, generation)
    if status == "arming" and not owned:
        raise OpenTransaction("arming").describe(module, context.get("planSha256"), row["name"])
    if status != "application" and not (owned and status in ("armed", "arming")):
        raise OpenTransaction("gate").describe(module, context.get("planSha256"), row["name"])


def resolve(gate, name, row, docker, context, *, locked=False, resume=None):
    binding = gate["identity"]
    owner = binding.get("module", "semantic")
    try:
        with ExitStack() as stack:
            if not locked:
                stack.enter_context(release_locks([binding]))
            return resolve_locked(gate, name, row, docker, context, resume)
    except OpenTransaction as error:
        raise error.describe(owner, context.get("planSha256")) from None


def journal_error(error, context=None):
    """Keep only the innermost project frame and a safe leaf, never exception text."""
    held = Held("RELEASE_JOURNAL_UNVERIFIED")
    frame = error.__traceback__
    root = Path(__file__).parent.parent
    while frame:
        source = Path(frame.tb_frame.f_code.co_filename)
        if source.is_relative_to(root) and re.fullmatch(r"[a-z0-9_]{1,40}[.]py", source.name):
            held.refused = f"{type(error).__name__} {source.name}:{frame.tb_lineno}"
        frame = frame.tb_next
    if isinstance(error, FileNotFoundError) and isinstance(error.filename, str):
        leaf = Path(error.filename).name
        if re.fullmatch(r"(?![a-f0-9]{12,})[a-z][a-z0-9_.-]{0,47}", leaf):
            held.missing = leaf
    if context is not None:
        context.update(vars(held))
    return held


def resolve_locked(gate, name, row, docker, context, resume=None):
    identity = gate["identity"]
    root = Path(identity["executorRoot"])
    state = root / "state"
    try:
        custody(state, stat.S_ISDIR)
        if docker.cfg.get("beforeAvvio"):
            require(identity["source"] == "module-install" and identity["module"] == "onboarding"
                    and docker.cfg["generation"]["roles"] == {"onboarding":name}
                    and not os.path.lexists(state/"gateway-head"), "GATEWAY_AVVIO_REQUIRED")
        elif "privateOpening" in gate:
            require(identity["source"] == "module-install" and "generation" in docker.cfg
                    and "recovery" in docker.cfg and RUN.fullmatch(gate["privateOpening"])
                    and read(state / "gateway-head") == dict(status="PENDING", phase="apply",
                                                             run=gate["privateOpening"]), "GATEWAY_RETRY_DRIFT")
        elif "recovery" in docker.cfg:
            gateway = read_head(state / "gateway-head")
            if not gateway or gateway.get("status") != "APPLIED":
                raise OpenTransaction("gateway-status")
        module = identity["source"] in ("module-release", "module-install")
        installing = identity["source"] == "module-install"
        if module and not installing:
            journal = Path(identity["journalRoot"])
            custody(journal, stat.S_ISDIR)
            transaction = module_history(state, journal, identity["module"],
                                         cid=row["cid"] if row else None, context=context)
        elif not module:
            semantic_idle(state)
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
        check_application(docker, row, launch, time.monotonic() + 30, identity.get("module", "semantic"), context,
                          owned=resume)
        return launch
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError, RecursionError) as error:
        raise journal_error(error, context) from None
