"""D-239. Interpret A2 evidence under the caller's lock. Never trust a sidecar as proof."""
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re
import time

from .contract import Held, digest, require

HEX = re.compile(r"[0-9a-f]{64}")
RUN = re.compile(r"[1-9][0-9]{0,19}")
SUCCESS, RETURN, CLEAN, SUPERSEDED, CHECK = (
    "riuscito", "tornato indietro", "fallito senza effetti", "superato", "da guardare")
RELEASE, INSTALL = "module-release", "module-install"
WAITING = "in attesa"
exists = os.path.lexists

RESTORE = Path("/var/lib/ouf-ripristino.json")
MACHINE = Path("/etc/machine-id")


def read_public(reader, *args):
    """Wait for transient I/O without replaying publication or consuming another approval."""
    for delay in (0.1, 0.5, 1):
        try:
            return reader(*args)
        except OSError:
            time.sleep(delay)
    return reader(*args)


def receipt_private(folder, anchor, restore):
    return folder/(digest([anchor, restore])+".key")


def receipt_transitions(restore, machine, read):
    """Only the local, root-owned A5 journal can delegate an original public pin."""
    try:
        restore.lstat()
    except FileNotFoundError:
        return {}
    state = read_public(read, restore)
    transitions = state.get("receiptTransitions", {})
    if "signing" in state["done"]:
        require(sorted(transitions) == state.get("signingIntent", []), "SIGNATURE_BINDING_CHANGED")
    if transitions:
        pin, host, _ = state["binding"]
        require(HEX.fullmatch(pin) and host == hashlib.sha256(read_public(machine.read_bytes)).hexdigest(),
                "SIGNATURE_BINDING_CHANGED")
        if "signing" in state["done"]:
            require(all(rows and rows[-1]["restore"] == [pin, host] for rows in transitions.values()),
                    "SIGNATURE_BINDING_CHANGED")
    return transitions


def local_binding(binding, read, stamp=None):
    transitions = receipt_transitions(RESTORE, MACHINE, read)
    return receipt_binding(binding, transitions, RESTORE.parent/"ouf-receipt-keys", stamp)


def receipt_binding(binding, transitions, folder, stamp=None):
    """A plan stays with the first cut that archived it. Never try successive keys."""
    anchor = binding["publicKey"]["sha256"]
    current = selected = binding
    frozen = set()
    seen = {anchor}
    for row in transitions.get(anchor, []):
        pin = row["public"]
        plans = row["plans"]
        require(set(row) == {"previous", "public", "restore", "plans"}
                and row["previous"] == current["publicKey"]["sha256"] and HEX.fullmatch(pin) and pin not in seen
                and len(row["restore"]) == 2 and all(HEX.fullmatch(v) for v in row["restore"])
                and plans == sorted(set(plans)) and all(HEX.fullmatch(v) for v in plans)
                and frozen.isdisjoint(plans), "SIGNATURE_BINDING_CHANGED")
        frozen.update(plans)
        seen.add(pin)
        current = dict(binding, publicKey=dict(path=str(folder/(pin+".der")), sha256=pin))
        if "privateKey" in binding:
            current["privateKey"] = str(receipt_private(folder, anchor, row["restore"]))
        if stamp not in frozen:
            selected = current
    return selected


@dataclass
class History:
    journal: Path
    read: object
    states: dict = field(default_factory=dict)
    warnings: set = field(default_factory=set)
    problems: list = field(default_factory=list)
    plans: dict = field(default_factory=dict)
    results: dict = field(default_factory=dict)
    runs: dict = field(default_factory=dict)
    applies: dict = field(default_factory=dict)
    closed_by: dict = field(default_factory=dict)
    clean_runs: dict = field(default_factory=dict)
    head: str | None = None
    tip: dict | None = None
    active: str | None = None
    terminal: str = "receipt.json"
    published: bool = False

    def block(self, marker, source=None, run=None):
        self.problems.append((marker, source, run))
        if isinstance(source, str) and HEX.fullmatch(source):
            self.states[source] = CHECK

    def close(self, save):
        """Under the exclusive A2 lock, publish only independently proved links."""
        if self.problems or not self.closed_by:
            return
        from .operation import receipt_identity
        for source, winner in self.closed_by.items():
            path = self.journal / source / "superseded.json"
            body = dict(status="SUPERSEDED", planSha256=source, supersededBy=winner,
                        receiptSha256=digest(receipt_identity(self.results[source])),
                        readySha256=digest(receipt_identity(self.results[winner])))
            if exists(path):
                require(self.read(path) == body, "JOURNAL_BINDING_CHANGED")
            else:
                save(path, body)


def unpublished(h):
    """Select a single missing publication by its bindings, never by run order."""
    candidates = [(source, run, "rollback") for marker, source, run in h.problems
                  if marker == "rollback.review" and h.states.get(source) != RETURN]
    for marker, source, _ in h.problems:
        if marker not in ("ready-pointer", "install-pointer") or source == h.head:
            continue
        receipt = h.results.get(source, {})
        runs = h.applies.get(source, [])
        if "releaseRun" in receipt:
            runs = [run for run in runs if run.name == receipt["releaseRun"]]
        if receipt.get("status") == "READY" and len(runs) == 1:
            phase = "migrate" if "migrationSha256" in receipt else "apply"
            candidates.append((source, runs[0].name, phase))
    if len(candidates) == 1:
        return candidates[0]


def prove_completion(h, state, tip, profile, key_path):
    """No signing, Docker access or new approval on the boot path."""
    from . import public_output
    source, phase = tip["planSha256"], tip["phase"]
    plan, receipt = h.plans[source], h.results[source]
    root, run, read = h.journal/source, state/tip["run"], h.read
    ready_head(state, plan["module"], source, plan, receipt, read, tip=tip)
    cid = receipt["successorCid"]
    start = read(root/"start-generation.json")
    signal = read(root/"release-signal.json")
    require("custody" in plan and receipt["releaseRun"] == tip["run"]
            and receipt["readyHttp"] == (204 if plan["module"] == "mcp" else 200)
            and HEX.fullmatch(receipt["immutableFrameSha256"])
            and read(root/"created.json") == {"cid": cid} and start["cid"] == signal["cid"] == cid
            and start["generation"] == receipt["successorFrameSha256"]
            and signal["epoch"][:2] == [cid, start["startedAt"]]
            and not any(exists(root/(k+".json")) for k in ("rollback-intent", "restore-start",
                        "return-intent", "return-receipt", "park-epoch", "failure"))
            and read(run/"plan")["status"] == "PLANNED"
            and read(run/"plan")["plan"] == plan, "MODULE_RECEIPT_DRIFT")
    claims = {"apply": source}
    if phase == "migrate":
        stage = read(root/"migration-plan.json")
        with public_output.scope(profile, key_path=key_path):
            require(public_output.migration_binding(stage) == receipt["migrationSha256"], "MIGRATION_REVIEW_UNPROVEN")
        require(read(root/"stage.json") == read(run/"apply.result")
                and stage["cid"] == cid and stage["planSha256"] == source
                and stage["generation"] == start["generation"]
                and stage["profileSha256"] == plan["profileSha256"]
                and read(root/"migration-review-consumed.json") == {"digest": receipt["migrationSha256"]},
                "MIGRATION_REVIEW_UNPROVEN")
        claims["migrate"] = receipt["migrationSha256"]
    else:
        require(plan["migrationMode"] == "none" and not exists(root/"stage.json"), "MODULE_RECEIPT_DRIFT")
    require(read(run/"approvals") == list(claims), "MODULE_APPROVAL_DRIFT")
    for name, pin in claims.items():
        require(HEX.fullmatch(pin) and read(state/("module-"+name+"-"+pin)) == read(run/(name+".review"))
                and not exists(run/(name+".held")), "MODULE_APPROVAL_DRIFT")


def preview(state, h, module, target, result, pointer=None, tip=None):
    """Validate the entire proposed history before publishing even the first file."""
    if exists(target):
        require(h.read(target) == result, "MODULE_RECEIPT_DRIFT")

    def projected(path):
        if path == target:
            return result
        if path == pointer:
            return tip
        return h.read(path)

    future = classify(state, h.journal, module, projected, pending=target, pointer=pointer)
    require(not future.problems, "MODULE_RELEASE_HISTORY_UNPROVEN")
    future.close(lambda path, body: None)  # Check existing closure bindings without writing.
    if tip:
        require(future.tip == tip and future.states[tip["planSha256"]] == SUCCESS,
                "MODULE_RELEASE_HEAD_DRIFT")
    else:
        require(future.states[result["planSha256"]] == RETURN, "MODULE_RETURN_DRIFT")


def return_started(root):
    return any(exists(root/name) for name in (
        "return-intent.json", "return-receipt.json", "rollback-intent.json", "restore-start.json",
        "park-intent.json", "parked.json", "failure.json", "install-return.json"))


def install_materials(profile, plan, stamp, cid, mounts, networks, *, ancestors=frozenset(),
                      physical=None, running=False):
    """Persistent part of the install gate, also checked by A2 after an admitted start."""
    binds = profile["install"].get("binds", [])
    require(len(mounts) == len(binds) and
            {(m["Source"], m["Destination"], m["RW"]) for m in mounts if m["Type"] == "bind"}
            == {(b["source"], b["target"], b["mode"] == "rw") for b in binds}, "INSTALL_MOUNT_DRIFT")
    facts = plan["preconditions"]["bindCustody"]
    require(len(facts) == len(binds), "INSTALL_MOUNT_DRIFT")
    binds, local = physical(profile, stamp, facts) if physical else (binds, facts)
    for bind, fact in zip(binds, local):
        path = Path(bind["source"])
        info = path.lstat()
        require(path.resolve() == path and (info.st_dev, info.st_ino) == (fact["dev"], fact["ino"]),
                "INSTALL_MOUNT_DRIFT")
        if physical or running:
            require((info.st_uid, info.st_gid, info.st_mode) == (fact["uid"], fact["gid"], fact["mode"]),
                    "INSTALL_MOUNT_DRIFT")
            if "sha256" in bind:
                with path.open("rb") as stream:
                    require(hashlib.file_digest(stream, "sha256").hexdigest() == bind["sha256"], "INSTALL_MOUNT_DRIFT")
    require(networks.keys() == profile["networks"].keys() == plan["preconditions"]["networks"].keys(),
            "INSTALL_NETWORK_DRIFT")
    for key, endpoint in networks.items():
        wanted = profile["networks"][key]
        network_id = plan["preconditions"]["networks"][key]["NetworkID"]
        allowed_ids = (network_id,) if running else ("", network_id)
        addresses = (wanted["ipv4"],) if running else ("", wanted["ipv4"])
        aliases = set(wanted["aliases"])
        observed = set(endpoint.get("Aliases") or [])
        observed.difference_update(ancestors - aliases)
        require((endpoint.get("IPAMConfig") or {}).get("IPv4Address") == wanted["ipv4"]
                and endpoint.get("IPAddress", "") in addresses
                and observed in (aliases, aliases | {cid[:12]})
                and endpoint.get("NetworkID") in allowed_ids,
                "INSTALL_NETWORK_DRIFT")


def check_return(plan, path, read):
    source = path.parent.name
    receipt = read(path)
    created = path.parent / "created.json"
    candidate = read(created)["cid"] if created.exists() else None
    require(not (path.parent / "create-intent.json").exists() or candidate, "MODULE_RETURN_DRIFT")
    require(receipt["planSha256"] == source and receipt["restoredCid"] == plan["oldCid"]
            and receipt["predecessorReadiness"] == "UP"
            and read(path.parent / "return-intent.json") == {"cid": candidate, "planSha256": source},
            "MODULE_RETURN_DRIFT")


def ready_head(state, module, source, plan, receipt, read, *, tip=None):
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
    if module == "mcp" and "custody" in plan:
        worker = read(run/"maintenance.proof")
        require(worker == dict(cid=receipt["successorCid"], planSha256=source,
                               frameSha256=receipt["successorFrameSha256"], status="SUCCEEDED")
                and receipt["readyHttp"] == 204 and receipt["workerProofSha256"] == digest(worker),
                "WORKER_PROOF_DRIFT")
    proposal = read(run / "plan")
    apply = read(run / "apply.review")
    phases = read(run / "approvals")
    require("apply" in phases and HEX.fullmatch(apply["review"]), "MODULE_APPROVAL_DRIFT")
    req = apply["request"]
    require(req["module"] == module and req["operation"] == "module-release" and req["run"] == run.name
            and req["phase"] == "apply" and req["digest"] == proposal["planSha256"] == digest(proposal["plan"])
            and proposal["plan"].get("sourcePlan", req["digest"]) == source, "MODULE_APPROVAL_DRIFT")
    if phase == "migrate":
        review = read(run / "migrate.review")
        staged = read(run / "apply.result")
        require("migrate" in phases and HEX.fullmatch(review["review"])
                and staged["status"] == "GATED" and staged["planSha256"] == source
                and staged["migrationSha256"] == receipt["migrationSha256"]
                and review["request"] == {**req, "phase": phase, "digest": staged["migrationSha256"]},
                "MODULE_APPROVAL_DRIFT")


def install_approval(state, run, req, plan, stamp, review, read):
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


def install_head(state, module, root, tip, plan, receipt, read):
    stamp = root.name
    require(RUN.fullmatch(tip["run"]) and tip["phase"] == "apply", "INSTALL_POINTER_DRIFT")
    run = state / tip["run"]
    proposal = read(run / "plan")
    review = read(run / "apply.review")
    req = review["request"]
    require(proposal["status"] == "PLANNED" and proposal["plan"] == plan
            and digest(plan) == stamp == proposal["planSha256"] == req["digest"]
            and req["module"] == plan["module"] == module and req["run"] == run.name
            and req["operation"] == plan["operation"] == "module-install"
            and req["phase"] == "apply" and HEX.fullmatch(review["review"])
            and install_approval(state, run, req, plan, stamp, review["review"], read), "MODULE_APPROVAL_DRIFT")
    cid = receipt["cid"]
    require(receipt == read(run / "apply.result") and receipt["status"] == "READY"
            and receipt["operation"] == "module-install" and receipt["planSha256"] == stamp
            and HEX.fullmatch(cid) and cid == read(root / "created.json")["cid"]
            and receipt["imageId"] == plan["ci"]["imageId"]
            and HEX.fullmatch(receipt["frameSha256"])
            and read(root / "generation.json") == read(root / "signal.json")
            == {"cid": cid, "generation": receipt["frameSha256"]},
            "INSTALL_RECEIPT_DRIFT")


def recorded_edge(module, source, receipt):
    """What the terminal receipt of an early release proves on its own.

    The first releases without a migration left no plan. Their receipt still names both
    generations: enough for a step of the past, never for the served release.
    """
    if (receipt.get("status") in ("READY", "HELD") and receipt.get("operation") == RELEASE
            and receipt.get("planSha256") == source
            and HEX.fullmatch(str(receipt.get("predecessorCid")))):
        return dict(module=module, operation=RELEASE, oldCid=receipt["predecessorCid"], edgeOnly=True)
    return {}


def entries(journal):
    """A first installation has no journal yet. A published head without one still blocks."""
    return journal.iterdir() if exists(journal) else ()


def optional(path, read):
    return read(path) if exists(path) else {}


def dispatches(h, state, module, pending=None):
    """Only reviews dispatch work. An approval alone has no native effect."""
    def present(path):
        return path == pending or exists(path)

    applies, returns = h.applies, {}
    for run in state.iterdir():
        if not RUN.fullmatch(run.name):
            continue
        if (not exists(run / "apply.review") and exists(run / "plan.review")
                and (exists(run / "plan") or exists(run / "apply.result"))):
            origin = optional(run / "plan.review", h.read).get("request", {})
            if origin.get("module") == module and origin.get("operation") in (INSTALL, RELEASE):
                if exists(run / "apply.result"):
                    result = h.read(run / "apply.result")
                    source = result.get("planSha256")
                    if not source or not HEX.fullmatch(source) or result.get("status") != "READY":
                        h.block("apply.review", run=run.name)
                    else:
                        h.warnings.add(source)
                        h.runs[source] = run.name
                        h.results[source] = result
                elif exists(run / "plan"):
                    proposal = h.read(run / "plan")
                    if proposal.get("status") == "HELD":
                        h.clean_runs[run.name] = proposal.get("reason")
        for phase in ("apply", "rollback", "migrate"):
            try:
                review = optional(run / (phase + ".review"), h.read)
                req = review.get("request", {})
                if not isinstance(req, dict):
                    raise ValueError
            except (ValueError, AttributeError):
                # A damaged historical review may be attributed only via its
                # independently bound proposal AND terminal result.
                if phase != "apply" or h.tip and h.tip["run"] == run.name:
                    raise
                proposal = h.read(run / "plan")
                plan = proposal["plan"]
                source = digest(plan)
                result = h.read(run / "apply.result")
                require(source == proposal["planSha256"] == result["planSha256"]
                        and result["status"] == "READY", "MODULE_APPROVAL_DRIFT")
                if plan.get("module") == module:
                    h.warnings.add(source)
                    h.plans[source], h.results[source], h.runs[source] = plan, result, run.name
                continue
            if req.get("module") != module or req.get("operation") not in (RELEASE, INSTALL):
                continue
            if phase == "migrate":
                if not exists(run / "apply.review") or not present(run / "migrate.result"):
                    h.block("migrate.review", run=run.name)
                else:
                    migration = h.read(run / "migrate.result")
                    stage = optional(run / "apply.result", h.read)
                    if (stage.get("status") != "GATED" or req.get("digest") != stage.get("migrationSha256")
                            or migration.get("planSha256") != stage.get("planSha256")
                            or migration.get("status") not in ("HELD", "READY", "ROLLED_BACK")):
                        h.block("migrate.review", run=run.name)
                continue
            stamp = req["digest"]
            require(HEX.fullmatch(stamp), "MODULE_APPROVAL_DRIFT")
            try:
                target = run / (phase + ".result")
                result = h.read(target) if present(target) else {}
                if not isinstance(result, dict):
                    raise ValueError
            except ValueError:
                if phase != "apply" or stamp == h.head:
                    raise
                h.warnings.add(stamp)
                result = {}
            if phase == "rollback":
                require(req["run"] == run.name and req["phase"] == phase and HEX.fullmatch(review["review"])
                        and phase in h.read(run / "approvals"), "MODULE_APPROVAL_DRIFT")
                if (result.get("status") == "HELD" and result.get("planSha256") == stamp
                        and result.get("reason") in ("RETURN_READY_REQUIRED", "RETURN_BASELINE_CHANGED")):
                    # These checks run before the first return intent. The native
                    # intent, if present, must still be reconciled independently.
                    h.clean_runs[run.name] = result["reason"]
                elif result.get("status") != "ROLLED_BACK":
                    h.block("rollback.review", stamp, run.name)
                else:
                    returns[stamp] = result
                continue
            try:
                proposal = optional(run / "plan", h.read)
                plan = proposal.get("plan", {})
                if not isinstance(plan, dict):
                    raise ValueError
            except (ValueError, AttributeError):
                if stamp == h.head or result.get("status") != "READY" or result.get("planSha256") != stamp:
                    raise
                h.warnings.add(stamp)
                proposal, plan = {}, {}
            source = plan.get("sourcePlan", stamp)
            require(HEX.fullmatch(source), "MODULE_APPROVAL_DRIFT")
            if plan and digest(plan) == stamp == proposal.get("planSha256") and source == stamp:
                h.plans[source] = plan
            if (source == stamp and source in h.plans and result.get("planSha256") == source
                    and result.get("status") == "HELD" and result.get("operation") == RELEASE
                    and result.get("reason") in ("MODULE_RECEIPT_SIGNATURE_INVALID", "MODULE_RECEIPT_SIGNATURE_REQUIRED")
                    and set(result) == {"operation", "planSha256", "reason", "status"}):
                # The predecessor signature is checked in observe(), before
                # creation of the transaction. A later plan may have the same digest.
                h.clean_runs[run.name] = result["reason"]
                continue
            if (not result and source == stamp and "custody" in plan and not exists(h.journal/source)
                    and optional(run/"apply.retry", h.read).get("waiting") is True):
                # No service mutation precedes the journal. Keep the published
                # generation available to the maintenance timer while draining.
                h.states[source], h.runs[source] = WAITING, run.name
                h.results[source] = h.read(run/"apply.retry")
                continue
            applies.setdefault(source, []).append(run)
            h.runs[source] = run.name
            if result.get("status") == "GATED":
                if present(run / "migrate.result"):
                    result = h.read(run / "migrate.result") or result
            elif not result and req["operation"] == INSTALL:
                result = optional(run / "apply.held", h.read)
            if result:
                h.results[source] = result
    return applies, returns


def parked(root, read):
    result = read(root / "parked.json")
    cid = read(root / "created.json")["cid"]
    require(result == dict(status="ROLLED_BACK", planSha256=root.name, cid=cid)
            and (cid is None or HEX.fullmatch(cid)), "INSTALL_RECEIPT_DRIFT")
    return result


def no_effect(root, result):
    # Only errors known to precede the first service mutation. Absence of
    # a receipt, a free lock or an unrecognised reason is never sufficient.
    return (result.get("reason") in {"ARTIFACT_CHANGED", "PRE_STOP_DRIFT", "CREATE_REQUEST_CHANGED",
                                     "LOADED_IMAGE_CHANGED", "LOADED_IMAGE_INCOMPLETE",
                                     "PLAN_CHANGED", "MIGRATION_ROLLBACK_BLOCKED"}
            and not result.get("successorCid") and result.get("rollback") in (None, "BLOCKED")
            and all(p.name in {"plan.json", "receipt.json", "baseline.private.json",
                               "database.private.json", "return-frame.json"} for p in root.iterdir()))


def read_tip(state, module, h, pointer=None):
    for suffix in ("ready", "installed"):
        path = state / ("module-" + module + "." + suffix)
        if path != pointer and not exists(path):
            continue
        tip = h.read(path)
        if "PENDING" in (tip.get("state"), tip.get("status")):
            h.block(path.name, tip.get("planSha256"), tip.get("run"))
            return
        require(HEX.fullmatch(tip["planSha256"]) and RUN.fullmatch(tip["run"]), "MODULE_RELEASE_HEAD_DRIFT")
        h.head, h.tip = tip["planSha256"], tip
        h.runs[h.head] = tip["run"]
        return suffix


def automatic_return(h, state, source, base):
    """A failed same-schema migration has no separate rollback dispatch."""
    plan, result = h.plans[source], h.results[source]
    if ("custody" not in plan or result.get("rollback") != "ROLLED_BACK" or h.head == source):
        return False
    root = h.journal / source
    read = h.read
    require(len(h.applies.get(source, ())) == 1, "MODULE_APPROVAL_DRIFT")
    run, = h.applies[source]
    candidate = result["successorCid"]
    restored = read(root / "restore-generation.json")
    epoch = restored["epoch"]
    proof = read(root / "return-proof.json")
    created = read(root / "create-proof.json")
    proposal = read(run / "plan")
    require(proposal["status"] == "PLANNED" and proposal["plan"] == plan and proposal["planSha256"] == source
            and result["operation"] == RELEASE and candidate != base and HEX.fullmatch(candidate)
            and proof == dict(cid=candidate, name=plan["custody"]["failedName"], isolated=True,
                              databaseSha256=plan.get("databaseSha256") or digest(plan["flywayBaseline"]),
                              restored=restored) and digest(proof) == result["returnProofSha256"]
            and created["cid"] == candidate and HEX.fullmatch(created["stableFrameSha256"])
            and read(root / "create-intent.json") == {"requestSha256": plan["requestSha256"]}
            and result["restoredCid"] == result["predecessorCid"] == base
            and result["predecessorReadiness"] == "UP"
            and result["predecessorReadyHttp"] == (204 if plan["module"] == "mcp" else 200)
            and read(root / "rollback-intent.json") == {"cid": base}
            and read(root / "created.json") == {"cid": candidate}
            and read(root / "restore-start.json")["cid"] == base
            and len(epoch) == 4 and epoch[0] == base
            and read(root / "restore-signal.json") == read(root / "restore-dispatch.json") == dict(cid=base, epoch=epoch)
            and read(root / "park-epoch.json")["cid"] == candidate, "MODULE_RETURN_DRIFT")
    claims = {"apply": source}
    if "migrationSha256" in result:
        stage = read(root / "stage.json")
        review = read(root / "migration-plan.json")["flywayReview"]
        require(result == read(run / "migrate.result") and stage == read(run / "apply.result")
                and stage["status"] == "GATED" and stage["planSha256"] == source
                and stage["migrationSha256"] == result["migrationSha256"]
                and stage["successorCid"] == candidate
                and read(root / "migration-review-consumed.json") == {"digest": stage["migrationSha256"]}
                and review == read(root / "flyway-plan.json")
                and review["pending"] == [] and review["before"] == review["after"], "MODULE_RETURN_DRIFT")
        claims["migrate"] = stage["migrationSha256"]
    else:
        forbidden = ["stage", "migration-review-consumed", "migration-intent", "migration-complete", "flyway-plan"]
        if plan["migrationMode"] != "none":
            forbidden.append("release-signal")
        require(result == read(run / "apply.result")
                and not any(exists(root / (key+".json")) for key in forbidden)
                and not any(exists(run / ("migrate."+key)) for key in ("review", "result", "retry", "held")),
                "MODULE_RETURN_DRIFT")
    require(read(run / "approvals") == list(claims), "MODULE_APPROVAL_DRIFT")
    for phase, pin in claims.items():
        claim = read(run / (phase + ".review"))
        req = claim["request"]
        require(req["operation"] == RELEASE and req["module"] == plan["module"]
                and HEX.fullmatch(pin) and req["phase"] == phase and req["digest"] == pin
                and req["run"] == run.name and HEX.fullmatch(claim["review"])
                and read(state / ("module-" + phase + "-" + pin)) == claim, "MODULE_APPROVAL_DRIFT")
        require(req == dict(read(run / "apply.review")["request"], phase=phase, digest=pin),
                "MODULE_APPROVAL_DRIFT")
    return True


def classify(state, journal, module, read, *, cid=None, verify_ready=None, pending=None, pointer=None):
    h = History(journal, read)
    lock = journal / (module + ".lock")
    if exists(lock):
        source = optional(lock / "owner.json", read).get("planSha256")
        marker = "module-lock"
        if isinstance(source, str) and HEX.fullmatch(source):
            root = journal / source
            if exists(root / "return-intent.json"):
                marker = "return-receipt.json"
            elif exists(root / "stage.json") and not exists(root / "receipt.json"):
                marker = "stage.json"
        h.block(marker, source)
        return h

    suffix = read_tip(state, module, h, pointer)
    if h.problems:
        return h
    if suffix == "ready" and verify_ready:
        verify_ready(journal / h.head)
    applies, returns = dispatches(h, state, module, pending)
    if h.tip:
        h.runs[h.head] = h.tip["run"]
    edges, failed, interrupted, isolations = {}, {}, [], {}
    seen = set()
    for root in entries(journal):
        source = root.name
        if not HEX.fullmatch(source):
            continue
        current = source == h.head
        try:
            plan = optional(root / "plan.json", read)
        except ValueError:
            if current or source not in h.plans:
                raise
            plan = {}
        if not current and source in h.plans and (not isinstance(plan, dict) or digest(plan) != source):
            plan = {}
        if plan.get("module", module) != module:
            continue
        seen.add(source)
        if not plan and not current:
            plan = h.plans.get(source, {})
            h.warnings.add(source)
        try:
            result = optional(root / "receipt.json", read)
        except ValueError:
            if current or h.results.get(source, {}).get("status") != "READY":
                raise
            result = {}
        if not current and h.results.get(source, {}).get("status") == "READY":
            # Use the independent A2 result only for missing fields. A conflict
            # over the identity or outcome is never a format upgrade.
            copy = h.results[source]
            if not isinstance(result, dict):
                result = {}
            keys = ("operation", "planSha256", "status", "predecessorCid", "successorCid", "cid")
            if result.get("status") in (None, "READY"):
                require(all(key not in result or key not in copy or result[key] == copy[key] for key in keys),
                        "MODULE_RECEIPT_DRIFT")
                if any(key in copy and key not in result for key in keys):
                    result = {**copy, **result}
                    h.warnings.add(source)
        if result.get("status") == "GATED" or (not result and exists(root / "stage.json")
                                                and not exists(root / "return-intent.json")):
            h.block("stage.json", source)
            continue
        if not plan and not current:
            plan = recorded_edge(module, source, result)
        if not plan:
            h.block("unpublished-plan", source)
            continue
        require(plan["module"] == module and ("edgeOnly" in plan or digest(plan) == source) and plan["operation"] in (RELEASE, INSTALL),
                "MODULE_RECEIPT_DRIFT")
        h.plans[source] = plan
        if result:
            h.results[source] = result
        if current:
            require((suffix == "installed") == (plan["operation"] == INSTALL), "MODULE_RELEASE_HEAD_DRIFT")
        if plan["operation"] == INSTALL:
            if exists(root / "parked.json"):
                proof = parked(root, read)
                if current:
                    # Parking does not rewrite .installed. A confirmed return
                    # permits a new install but cannot authorize a live service.
                    if source not in returns or cid is not None:
                        h.block("install-return", source)
                        continue
                    install_head(state, module, root, h.tip, plan, result, read)
                    h.head = h.tip = None
                if source in returns:
                    require(returns.pop(source) == proof, "MODULE_RETURN_DRIFT")
                h.states[source] = RETURN
                failure = optional(root / "failure.json", read)
                h.results[source] = failure or proof
                if failure:
                    isolations[source] = digest(proof)
                continue
            if any(exists(root / marker) for marker in ("park-intent.json", "failure.json", "install-return.json")):
                h.block("install-return", source)
                continue
            if current:
                install_head(state, module, root, h.tip, plan, result, read)
                h.active = result["cid"]
            elif result.get("status") != "READY" or result.get("planSha256") != source:
                h.block("install-pointer", source)
                continue
            h.states[source] = SUCCESS
            continue

        base = plan["oldCid"]
        require(HEX.fullmatch(base), "MODULE_RECEIPT_DRIFT")
        returning = exists(root / "return-intent.json")
        if current:
            if result.get("status") != "READY":
                h.block("receipt.json", source)
                continue
            ready_head(state, module, source, plan, result, read, tip=h.tip)
            h.active = base if returning else result["successorCid"]
        if returning:
            path = root / "return-receipt.json"
            if not exists(path) or source not in returns:
                h.block("return-receipt.json", source)
                continue
            require(returns.pop(source) == read(path), "MODULE_RETURN_DRIFT")
            check_return(plan, path, read)
            h.states[source] = RETURN
            if current:
                h.terminal = path.name
            elif not result:
                interrupted.append(source)
            continue
        require(not exists(root / "return-receipt.json"), "MODULE_RETURN_DRIFT")
        if result.get("status") == "READY":
            successor = result["successorCid"]
            if not current and exists(root / "created.json"):
                require(read(root / "created.json").get("cid") == successor, "MODULE_CREATE_DRIFT")
            elif not current:
                require(result.get("predecessorCid") == base, "MODULE_CREATE_DRIFT")
            require(result["planSha256"] == source and result.get("predecessorCid", base) == base
                    and HEX.fullmatch(successor) and successor != base and successor not in edges,
                    "MODULE_RELEASE_HISTORY_UNPROVEN")
            edges[successor] = source
            h.states[source] = SUCCESS
            if not current:
                try:
                    run = h.runs.get(source)
                    require(run and exists(state / run / "plan") and exists(state / run / "approvals"),
                            "MODULE_APPROVAL_DRIFT")
                    phase = "migrate" if exists(state / run / "migrate.result") else "apply"
                    ready_head(state, module, source, plan, result, read,
                               tip=dict(run=run, phase=phase, planSha256=source))
                except (Held, KeyError, TypeError, ValueError, OSError, AttributeError):
                    h.warnings.add(source)
        elif (result.get("status") == "HELD" and result.get("planSha256") == source
              and result.get("predecessorCid", base) == base):
            if exists(root / "migration-intent.json") and not exists(root / "migration-complete.json"):
                h.block("stage.json", source)
            elif no_effect(root, result):
                h.states[source] = CLEAN
            else:
                failed[source] = base
        else:
            h.block("receipt.json", source)

    if h.head and h.head not in seen:
        h.block("ready-pointer", h.head)
    for source in returns:
        h.block("return-receipt.json", source)
    for source, runs in applies.items():
        for run in runs:
            if source not in seen:
                result = h.results.get(source, {})
                if (result.get("status") == "HELD" and result.get("planSha256", source) == source
                        and source in h.plans and result.get("reason") in
                        ("PLAN_CHANGED", "MIGRATION_ROLLBACK_BLOCKED", "SERVICE_EXISTS", "ARTIFACT_CHANGED")):
                    h.states[source] = CLEAN
                elif not result and not exists(journal / source) and not any(
                        exists(run / (phase + suffix)) for phase in ("apply", "migrate", "rollback")
                        for suffix in (".result", ".retry", ".held")) and not any(
                        exists(run / (phase + ".review")) for phase in ("migrate", "rollback")):
                    # Lock and plan directory precede every effect, and the directory is never
                    # removed. Both absent: the process died between approval and first effect.
                    h.clean_runs[run.name] = "INTERRUPTED_BEFORE_EFFECT"
                else:
                    h.block("apply.review", source, run.name)
            elif len(runs) > 1 and run / "apply.result" != pending and not exists(run / "apply.result") and not any(
                    "sourcePlan" in optional(r / "plan", read).get("plan", {}) for r in runs):
                h.block("apply.review", source, run.name)

    # Walk from the published generation only. Neither run numbers, timestamps,
    # sidecars nor returned candidates establish an ordering.
    ancestors = {}
    cursor = h.active
    while cursor in edges:
        source = edges.pop(cursor)
        cursor = h.plans[source]["oldCid"]
        require(cursor != h.active and cursor not in ancestors, "MODULE_RELEASE_HISTORY_UNPROVEN")
        ancestors[cursor] = source
    for source in edges.values():
        h.block("ready-pointer", source)
    for source in interrupted:
        base = h.plans[source]["oldCid"]
        if base not in ancestors:
            require(h.terminal == "receipt.json" and h.active in (None, base), "MODULE_RETURN_ORDER_UNPROVEN")
            h.head, h.active, h.terminal = source, base, "return-receipt.json"
    for source, base in failed.items():
        result = h.results[source]
        candidate = result.get("successorCid")
        # A gap in the older documents is harmless when the receipt itself names the base.
        if ("custody" in h.plans[source] and (base in ancestors or base == h.active)
                and candidate != h.active and candidate not in ancestors and automatic_return(h, state, source, base)):
            h.states[source] = RETURN
        elif ("custody" not in h.plans[source] and base in ancestors and (source not in h.warnings or result.get("predecessorCid") == base)
                and candidate != h.active
                and candidate not in ancestors and not exists(journal / source / "return-intent.json")):
            h.states[source] = SUPERSEDED
            h.closed_by[source] = ancestors[base]
        else:
            h.block("receipt.json", source)
    # An install has no predecessor CID. Its approved plan instead commits to
    # every isolation observed before CREATE. A bare HELD is not such a proof.
    if h.head and h.states.get(h.head) == SUCCESS and h.plans[h.head]["operation"] == INSTALL:
        prior = h.plans[h.head].get("preconditions", {}).get("previousIsolations", [])
        for source, binding in isolations.items():
            if binding in prior:
                h.states[source] = SUPERSEDED
                h.closed_by[source] = h.head
    for source, status in list(h.states.items()):
        if status == SUCCESS and source != h.head and h.plans[source]["operation"] == INSTALL:
            if h.results[source]["cid"] not in ancestors:
                h.block("install-pointer", source)
    if cid is not None and h.active and cid != h.active:
        h.block("cid", h.head)
    return h
