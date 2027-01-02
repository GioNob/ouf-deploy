"""Installed module release phases, serialized by the common root entrypoint."""
from contextlib import ExitStack
import json
import store
from pathlib import Path

from module_release import history, operation, recovery, retention, return_operation
from module_release.contract import Held as ReleaseHeld, require
import module_receipt
from mandate import Held, digest, hex64, intent, need
from store import Journal, read, save

RESTART_RECEIPTS = Path("/var/lib/ouf-platform/receipts")


def publication_approval(state, run, phase, plan, stamp, reviewed):
    """Check consumption, including the independent claim used by reviewed releases."""
    review = read(run / (phase + ".review"))
    req = review["request"]
    expected = ["apply", "migrate"] if phase == "migrate" else [phase]
    installing = plan["operation"] == history.INSTALL
    if installing and "windowRun" in req:
        # install_head checks the parent window, claim and bootstrap receipt.
        need(phase == "apply", "MODULE_APPROVAL_DRIFT")
        expected = []
    need(req["operation"] == plan["operation"] and req["module"] == plan["module"]
         and req["phase"] == phase and req["run"] == run.name and hex64(review["review"])
         and read(run / "approvals") == expected and not history.exists(run / (phase + ".held")),
         "MODULE_APPROVAL_DRIFT")
    if phase == "rollback":
        need(req["digest"] == stamp, "MODULE_APPROVAL_DRIFT")
    else:
        proposal = read(run / "plan")
        need(proposal["status"] == "PLANNED"
             and read(run / "plan.review")["request"] == dict(req, phase="plan", digest=intent(req)),
             "MODULE_PARENT_DRIFT")
        if proposal["plan"] != plan:
            # Only an approved recovery dispatch can publish a different source plan.
            recovery_plan = proposal["plan"]
            need(recovery_plan["operation"] == "module-recovery" and recovery_plan["sourcePlan"] == stamp
                 and recovery_plan["profileSha256"] == plan["profileSha256"], "MODULE_PARENT_DRIFT")
        if reviewed:
            for name in expected:
                claim = read(run / (name + ".review"))
                binding = claim["request"]["digest"]
                need(hex64(binding) and read(state / ("module-" + name + "-" + binding)) == claim,
                     "MODULE_APPROVAL_DRIFT")
    if installing:
        from mandate import install_execution, install_host
        execution = read(run / (phase + ".execution"))
        host = read(state / ("install-host-" + stamp))
        runner = host["runnerName"]
        need(execution == install_execution(req, runner, execution["jobId"], review["review"])
             and install_host(req, host, runner, state) == host, "MODULE_INSTALL_REVIEW_DRIFT")


def verify_successor(profile, rt, root, plan, run, phase, receipt, reviewed):
    cid = receipt["successorCid"]
    doc = rt.inspect(profile["container"])
    need(doc["Id"] == cid and doc["State"]["Running"] and doc["Image"] == plan["ci"]["imageId"]
         and read(root / "created.json") == {"cid": cid}, "MODULE_CREATE_DRIFT")
    start = operation.reviewed.start_proof(cid, doc, include_epoch=reviewed)
    need(read(root / "start-generation.json") == start
         and start["generation"] == receipt["successorFrameSha256"]
         and read(root / "release-signal.json") == dict(cid=cid, epoch=operation.epoch(doc)),
         "TERMINAL_GENERATION_CHANGED")
    expected = dict(operation=history.RELEASE, status="READY", planSha256=root.name,
                    predecessorCid=plan["oldCid"], successorCid=cid, readiness="UP",
                    successorFrameSha256=start["generation"], readyHttp=receipt["readyHttp"])
    if reviewed:
        expected.update(operation.reviewed.dossier.receipt(plan), releaseRun=run.name)
    if "custody" in plan:
        expected["immutableFrameSha256"] = operation.reviewed.frame.immutable(doc)
        if plan["module"] == "mcp":
            expected["workerProofSha256"] = digest(read(run/"maintenance.proof"))
        if plan["module"] == "semantic":
            expected["jarSha256"] = read(root/"flyway-plan.json")["jarSha256"]
    if phase == "migrate":
        stage = read(root / "migration-plan.json")
        migration = operation.public_output.migration_binding(stage)
        gated = read(root / "stage.json")
        need(stage["planSha256"] == root.name and stage["cid"] == cid
             and stage["profileSha256"] == plan["profileSha256"]
             and stage["generation"] == start["generation"]
             and gated == read(run / "apply.result") and gated["successorCid"] == cid
             and gated["predecessorCid"] == plan["oldCid"]
             and read(root / "migration-review-consumed.json") == {"digest": migration},
             "MIGRATION_REVIEW_UNPROVEN")
        expected["migrationSha256"] = migration
    else:
        need(plan["migrationMode"] == "none" and not history.exists(root / "stage.json"),
             "MIGRATION_REVIEW_UNPROVEN")
    expected.update(operation.event_fields(receipt))
    need(receipt == expected and receipt["readyHttp"] in profile["readiness"]["acceptStatus"],
         "MODULE_RECEIPT_DRIFT")


def verify_install(profile, rt, root, plan, run, receipt):
    from module_release import generation, install_operation as install
    need(set(receipt) - operation.event_fields(receipt).keys() == {"operation", "status", "cid", "imageId", "frameSha256", "planSha256", "readyHttp"}
         and receipt["readyHttp"] in profile["readiness"]["acceptStatus"], "INSTALL_POINTER_DRIFT")

    def checked():
        doc = rt.inspect(profile["container"])
        need(doc["Image"] == receipt["imageId"] and install.ready_frame(profile, doc, receipt), "INSTALL_POINTER_DRIFT")
        return doc

    if "generation" not in profile:
        checked()
        return
    if plan["module"] == "mcp":
        need(read(run / "maintenance.proof") == dict(cid=receipt["cid"], planSha256=root.name,
             frameSha256=receipt["frameSha256"], status="SUCCEEDED"), "WORKER_PROOF_DRIFT")
    generation.confirm_available(profile, rt, checked)


def verify_rollback(profile, rt, root, plan, result):
    if plan["operation"] == history.INSTALL:
        from module_release import install_operation as install
        failed = rt.inspect(profile["install"]["failedName"], missing=True)
        need(rt.inspect(profile["container"], missing=True) is None, "INSTALL_RETURN_DRIFT")
        if result["cid"] is None:
            need(failed is None and read(root / "install-return.json") == dict(planSha256=root.name),
                 "INSTALL_RETURN_DRIFT")
        else:
            need(failed and failed["Id"] == result["cid"] and not failed["NetworkSettings"]["Networks"]
                 and install.same_stopped_run(failed, install.park_proof(failed), read(root / "park-intent.json")),
                 "PARK_UNCONFIRMED")
        return
    doc = rt.inspect(profile["container"])
    status = result["predecessorReadyHttp"]
    expected = dict(status="ROLLED_BACK", planSha256=root.name, restoredCid=plan["oldCid"],
                    predecessorReadiness="UP", predecessorReadyHttp=status)
    if "configDelta" in profile:
        expected["configDeltaSha256"] = plan["configDeltaSha256"]
    if return_operation.is_batch_return(profile):
        expected.update(predecessorImageId=plan["oldImage"], targetSchemaSha256=plan["targetSchemaSha256"],
                        batchAdmissionsClosed=True, batchQueueDrained=True, batchWriterFenced=True)
    expected.update(operation.event_fields(result))
    need(result == expected and status in profile["readiness"]["acceptStatus"]
         and doc["Id"] == plan["oldCid"] and doc["State"]["Running"] and doc["Image"] == plan["oldImage"],
         "MODULE_RETURN_DRIFT")
    restored = dict(generation=operation.snapshot(doc))
    if operation.reviewed.enabled(profile):
        restored["epoch"] = operation.epoch(doc)
    need(read(root / "restore-generation.json") == restored
         and read(root / "restore-signal.json") == dict(cid=doc["Id"], epoch=operation.epoch(doc)),
         "RESTORE_GENERATION_CHANGED")
    failed = rt.inspect(profile["failedName"])
    need(failed["Id"] == read(root / "created.json")["cid"] and not failed["State"]["Running"]
         and not failed["NetworkSettings"]["Networks"], "PARK_UNCONFIRMED")


def publish_completion(state, profile, module, rt, prior, source, issuer, phase, *, issue):
    root, run = prior.journal / source, state / issuer
    plan = read(root / "plan.json")
    need(digest(plan) == source and plan["module"] == module == profile["module"]
         and plan["operation"] in (history.INSTALL, history.RELEASE), "MODULE_PARENT_DRIFT")
    installing = plan["operation"] == history.INSTALL
    reviewed = not installing and operation.reviewed.enabled(profile)
    publication_approval(state, run, phase, plan, source, reviewed)
    target = run / (phase + ".result")
    with operation.public_output.scope(dict(profile)):
        need(operation.public_output.profile_binding(profile, plan) == plan["profileSha256"],
             "RECOVERY_PROFILE_CHANGED")
        if phase == "rollback":
            result = read(root / ("parked.json" if installing else "return-receipt.json"))
            need(not history.exists(target) and result["status"] == "ROLLED_BACK"
                 and result["planSha256"] == source, "MODULE_RETURN_DRIFT")
            history.preview(state, prior, module, target, result)
            verify_rollback(profile, rt, root, plan, result)
            save(target, result)
            return
        need(not history.return_started(root), "MODULE_RETURN_STARTED")
        result = read(root / "receipt.json")
        pointer = state / ("module-" + module + (".installed" if installing else ".ready"))
        tip = dict(run=issuer, phase=phase, planSha256=source)
        need(prior.active is None or not installing and plan["oldCid"] == prior.active,
             "MODULE_RELEASE_HEAD_DRIFT")
        history.preview(state, prior, module, target, result, pointer, tip)
        if installing:
            verify_install(profile, rt, root, plan, run, result)
        else:
            verify_successor(profile, rt, root, plan, run, phase, result, reviewed)
            if "receiptSigning" in profile:
                # A second interruption must never leave a new unsigned head.
                if history.exists(root / "receipt.ed25519"):
                    module_receipt.attest(profile["receiptSigning"], root)
                else:
                    need(issue is not None, "MODULE_RECEIPT_SIGNER_REQUIRED")
                    issue(root)
        if not history.exists(target):
            save(target, result)
        save(pointer, tip, replace=True)


def reconcile_history(state, profile, module, *, cid=None, runtime=None, issue=None):
    """Exclusive executor lock. Repair an interrupted publication without replaying a phase."""
    journal = Path(profile["journal"])
    def verify(directory):
        if "receiptSigning" in profile:
            module_receipt.attest(profile["receiptSigning"], directory)

    try:
        result = history.classify(state, journal, module, read, cid=cid, verify_ready=verify)
        candidate = history.unpublished(result) if runtime is not None else None
        if candidate:
            try:
                publish_completion(state, profile, module, runtime, result, *candidate, issue=issue)
            except (Held, ReleaseHeld) as error:
                raise Held(f"RELEASE_TRANSACTION_OPEN modulo {module}, run {candidate[1]}, {error}") from None
            result = history.classify(state, journal, module, read, cid=cid, verify_ready=verify)
            result.published = candidate[2] != "rollback"
    except (KeyError, ValueError, TypeError, AttributeError, OSError):
        raise Held(f"RELEASE_TRANSACTION_OPEN modulo {module}, "
                   "prove di pubblicazione mancanti o incoerenti") from None
    if result.problems:
        marker, source, run = result.problems[0]
        ref = "run " + run if run and history.RUN.fullmatch(run) else (
            "piano " + source[:12] if hex64(source) else "piano non identificato")
        raise Held(f"RELEASE_TRANSACTION_OPEN modulo {module}, {ref}, {marker}. "
                   "Verificare ouf-rilasci e completare la fase interrotta con A2")
    result.close(save)
    return result


def close_history(state, profile, module, source, cid):
    # A2 has just checked the published result. No older journal means
    # no sidecars to write and no need to reopen the new receipt.
    if any(entry.name != source and history.HEX.fullmatch(entry.name)
           for entry in history.entries(Path(profile["journal"]))):
        reconcile_history(state, profile, module, cid=cid)


def installed_worker(root, cfg):
    from module_release import install_operation as install
    from module_release.generation import transient
    pointer = root / "module-mcp.installed"
    need(pointer.is_file() and "mcp" in cfg["modules"], "MCP_WORKER_PROOF_PENDING")
    tip = read(pointer)
    path = root / tip["run"]
    p = cfg["modules"]["mcp"]
    stamp = tip["planSha256"]
    need(hex64(stamp) and tip["phase"] == "apply" and "generation" in p, "WORKER_SCOPE")
    plan = read(path / "plan")["plan"]
    with operation.public_output.scope(p, key_path=cfg.get("fingerprintKeyFile")):
        operation.public_output.use_plan(plan)
        need(digest(plan) == stamp and plan["profileSha256"] == operation.public_output.binding("profile", p),
             "MCP_PROFILE_DRIFT")
        journal = Path(p["journal"]) / stamp
        need(not any((journal / name).exists() for name in ("park-intent.json", "parked.json", "install-return.json")),
             "WORKER_RETURNING")
        receipt = read(path / "apply.result")
        need(receipt["planSha256"] == stamp and receipt == read(journal / "receipt.json")
             and receipt["status"] == "READY" and (path / "maintenance.proof").is_file(), "WORKER_PROOF_DRIFT")
        try:
            maintenance_proof(p, install.engine(p), path, receipt)
        except (OSError, ReleaseHeld) as error:
            if transient(error):
                raise Held("MCP_WORKER_PROOF_PENDING") from None
            raise
    return digest(read(path / "maintenance.proof"))


def maintenance_proof(profile, rt, directory, receipt, guard=None):
    """Run one private cycle as the installed user. Never dispatch a second running exec."""
    from module_release import generation, install_operation as install
    cid = receipt["cid"]
    need(receipt["readyHttp"] == 204 and receipt["imageId"] == profile["ci"]["imageId"]
         and (profile.get("sameSchema") or profile["install"]["user"] == "10005:10005"), "WORKER_SCOPE")
    binding = dict(cid=cid, planSha256=receipt["planSha256"], frameSha256=receipt["frameSha256"])
    proof = directory / "maintenance.proof"
    def live():
        doc = rt.inspect(cid)
        if profile.get("sameSchema"):
            need(doc["Id"] == cid and doc["State"]["Running"] and operation.snapshot(doc) == binding["frameSha256"],
                 "WORKER_FRAME_DRIFT")
        else:
            need(install.ready_frame(profile, doc, receipt), "WORKER_FRAME_DRIFT")
        return doc
    if proof.is_file():
        need(read(proof) == dict(binding, status="SUCCEEDED"), "WORKER_PROOF_DRIFT")
        generation.confirm_available(profile, rt, live)
        return
    generation.confirm_available(profile, rt, live)
    index = 0
    while True:
        prefix = f"maintenance-{index}"
        key = prefix+".exec"
        outcomes = [suffix for suffix in (".failed", ".lost")
                    if history.exists(directory/(prefix+suffix))]
        if not outcomes:
            break
        prior = read(directory/key)
        need(len(outcomes) == 1 and hex64(prior["execId"]) and prior == dict(binding, execId=prior["execId"])
             and read(directory/(prefix+outcomes[0])) == prior, "WORKER_EXEC_DRIFT")
        index += 1
    if not (directory / key).exists():
        command = ["/usr/local/bin/ouf-mcp", "maintenance-worker", "--once"]
        if guard:
            guard()
        created = rt.api("POST", "/containers/" + cid + "/exec",
                         dict(Cmd=command, User="10005:10005", AttachStdout=False, AttachStderr=False, Tty=False))
        need(hex64(created["Id"]), "WORKER_EXEC_INVALID")
        save(directory / key, dict(binding, execId=created["Id"]))
    claim = read(directory / key)
    ident = claim["execId"]
    need(hex64(ident) and claim == dict(binding, execId=ident), "WORKER_EXEC_DRIFT")
    path = "/exec/" + ident
    for attempt in range(profile["readiness"]["attempts"]):
        status = rt.api("GET", path + "/json", missing=True)
        if status is None:
            # The daemon may have forgotten an exec even while its process survives.
            # No durable exit: only a new, distinct periodic cycle can prove success.
            if live().get("ExecIDs"):
                raise generation.Retry("WORKER_PENDING")
            top = rt.api("GET", "/containers/"+cid+"/top?ps_args=-eo%20pid,args")
            rows = top["Processes"]
            need(top["Titles"] == ["PID", "COMMAND"] and rows
                 and all(len(row) == 2 and row[0].isdigit() and row[1] for row in rows), "WORKER_EXEC_DRIFT")
            if any("maintenance-worker" in command for _, command in rows):
                raise generation.Retry("WORKER_PENDING")
            generation.confirm_available(profile, rt, live)
            save(directory/(prefix+".lost"), claim)
            break
        need(status["ContainerID"] == cid and status["ID"] == ident, "WORKER_EXEC_DRIFT")
        if status["Running"] is False:
            code = status["ExitCode"]
            if code is None and not attempt:
                live()
                if guard:
                    guard()
                rt.api("POST", path + "/start", dict(Detach=True, Tty=False))
            elif code == 0:
                # This records the worker's exit, not the current health of PID 1.
                live()
                save(proof, dict(binding, status="SUCCEEDED"))
                generation.confirm_available(profile, rt, live)
                return
            elif code == 1:
                save(directory / f"maintenance-{index}.failed", claim)
                break
            elif code is not None:
                raise Held("WORKER_CONFIGURATION")
        rt.pause()
    raise generation.Retry("WORKER_PENDING")


class ModuleInstall:
    def __init__(self, cfg, root, req):
        self.cfg = cfg
        self.profile = cfg["modules"][req["module"]]
        self.path = root / req["run"]
        self.req = req

    def execute(self, review):
        from module_release import install_operation as install
        req, path, profile = self.req, self.path, self.profile
        phase = req["phase"]
        rt = install.engine(profile)
        operation.confirm(path, phase + ".review", {"request": req, "review": review})
        if "windowRun" in req:
            from d213 import active
            parent = path.parent / req["windowRun"]
            if req["module"] == "mcp":
                from gateway_operation import verified_catalogue, catalogue_pending
                try:
                    verified_catalogue(path.parent, self.cfg, read(path.parent / "gateway-head"))
                except Exception as error:
                    if not catalogue_pending(error):
                        raise
                    pending = dict(status="RETRY", reason="CATALOGUE_PENDING", digest=req["digest"], sameRun=True)
                    save(path / (phase + ".retry"), pending, replace=True)
                    return pending
            window = read(parent / "plan")
            active(path.parent, parent, window)
        if phase == "plan":
            replay = "windowRun" in req and (path / "plan").is_file()
            if replay:
                result = read(path / "plan")
                need(result["status"] == "PLANNED" and result["planSha256"] == digest(result["plan"])
                     and read(parent / (req["module"] + ".plan")) == dict(run=req["run"], digest=result["planSha256"]),
                     "WINDOW_PLAN_DRIFT")
            else:
                if not req.get("resumePlan"):
                    reconcile_history(path.parent, profile, req["module"], runtime=rt)
                result = install.plan(profile, rt, resume=req.get("resumePlan"))
            if result["status"] == "RETRY":
                save(path / "plan.retry", result, replace=True)
                return dict(result, digest=req["digest"], sameRun=True)
            if "windowRun" in req and result["status"] == "PLANNED":
                body = result["plan"]
                from d213 import verify_install
                verify_install(parent, profile, body)
                operation.confirm(parent, req["module"] + ".plan", dict(run=req["run"], digest=digest(body)))
            if not replay:
                save(path / "plan", result)
            need(result["status"] == "PLANNED", result.get("reason", "MODULE_INSTALL_PLAN_HELD"))
            return dict(status="PLANNED", digest=result["planSha256"], installReview=install.public_review(result["plan"]))
        stamp = req["digest"]
        if phase == "apply":
            approved = read(path / "plan.review")["request"]
            proposal = read(path / "plan")
            need(intent(req) == approved["digest"] == intent(approved)
                 and proposal["status"] == "PLANNED" and stamp == proposal["planSha256"] == digest(proposal["plan"]),
                 "MODULE_PARENT_DRIFT")
            if "windowRun" in req:
                need(read(parent / (req["module"] + ".plan")) == dict(run=req["run"], digest=stamp),
                     "WINDOW_PLAN_DRIFT")
                if (path / "apply.result").exists():
                    ready = read(path / "apply.result")
                    journal = Path(profile["journal"]) / stamp
                    need(ready.get("status") == "READY" and ready.get("planSha256") == stamp
                         and read(journal / "receipt.json") == ready and read(journal / "plan.json") == proposal["plan"]
                         and not history.return_started(journal)
                         and (req["module"] != "mcp" or (path / "maintenance.proof").is_file()),
                         "INSTALL_POINTER_DRIFT")
                from d213 import guarded
                result = guarded(window, install.apply, profile, stamp, rt)
            else:
                result = install.apply(profile, stamp, rt)
            if result["status"] == "READY" and "generation" in profile and req["module"] == "mcp":
                from module_release.generation import transient
                try:
                    if "windowRun" in req:
                        maintenance_proof(profile, rt, path, result, lambda: active(path.parent, parent, window))
                    else:
                        maintenance_proof(profile, rt, path, result)
                except (OSError, ReleaseHeld) as error:
                    if not transient(error):
                        raise
                    result = dict(status="RETRY", reason="WORKER_PENDING", planSha256=stamp)
        else:
            result = install.rollback(profile, stamp, rt)
        if result["status"] == "RETRY":
            save(path / (phase + ".retry"), result, replace=True)
            return {"status": "RETRY", "digest": stamp, "reason": result["reason"],
                    **({"sameRun": True} if "generation" in profile else {})}
        if result["status"] == "HELD":
            save(path / (phase + ".held"), result, replace=True)
            raise Held(result["reason"])
        operation.confirm(path, phase + ".result", result)
        if phase == "apply" and result["status"] == "READY":
            tip = path.parent / ("module-" + req["module"] + ".installed")
            pointer = {"run": req["run"], "phase": phase, "planSha256": stamp}
            if not tip.exists() or read(tip) != pointer:
                try:
                    current = rt.inspect(profile["container"], missing=True)
                    need(install.ready_frame(profile, current, result), "INSTALL_POINTER_DRIFT")
                    if "windowRun" in req:
                        active(path.parent, parent, window)
                    save(tip, pointer, replace=True)
                except (OSError, ReleaseHeld) as error:
                    from module_release.generation import transient
                    if "windowRun" not in req or not transient(error):
                        raise
                    pending = dict(status="RETRY", digest=stamp, reason="INSTALL_POINTER_PENDING", sameRun=True)
                    save(path / "apply.retry", pending, replace=True)
                    return pending
            close_history(path.parent, profile, req["module"], stamp, result["cid"])
        return {"status": result["status"], "digest": stamp, "receipt": result}


def same_review(path, phase, claim, local_resume=False):
    # Actions needs a recorded RETRY. A local restart rechecks the deposited vote and claim.
    if not local_resume and not (path / (phase + ".retry")).is_file():
        return False
    need(read(path / (phase + ".review")) == claim, "MODULE_RETRY_DRIFT")
    return True


class ModuleRelease:
    local_resume = False

    def __init__(self, cfg, root, req):
        from module_release.contract import ordinary_release
        self.profile = ordinary_release(cfg, req["module"])
        self.path = Journal(root / req["run"]).path
        self.req = req
        self.runtime = operation.Docker(self.profile)
        peer = cfg["modules"].get("mcp", {})
        if req["module"] == "onboarding" and peer.get("dockerSocket") == self.profile["dockerSocket"]:
            self.runtime.flyway_peer = peer.get("migration", {}).get("database")

    def release_worker(self, cid, stamp, proof):
        from module_release.generation import transient
        receipt = dict(cid=cid, planSha256=stamp, imageId=self.profile["ci"]["imageId"],
                       frameSha256=proof["successorFrameSha256"], readyHttp=proof["readyHttp"])
        try:
            maintenance_proof(self.profile, self.runtime, self.path, receipt)
        except Exception as error:
            if transient(error):
                raise operation.SignalRetry("WORKER_PENDING") from None
            raise
        return digest(read(self.path/"maintenance.proof"))

    def apply_candidate(self, stamp):
        rt, p = self.runtime, self.profile
        with ExitStack() as locks:
            if p.get("sameSchema") and p["module"] == "semantic":
                mirror = Path(p["inbox"]).parent / "ontopia-updates/release.json"
                if mirror.exists() and json.loads(store.trusted(mirror).read_bytes())["reason"] in ("SWITCH", "RETURN"):
                    return dict(status="RETRY", planSha256=stamp, reason="ONTOPIA_TRANSITION_PENDING", waiting=True)
            if p.get("sameSchema") and p["module"] == "mcp":
                def begin(old):
                    confirm = locks.enter_context(operation.postgres.admission(rt, old))
                    confirm()
                rt.begin_admission = begin
                rt.end_admission = locks.close
            if self.local_resume and (Path(p["journal"])/stamp/"stop-intent.json").exists():
                return operation.reviewed.resume(p, rt, stamp)
            return operation.apply(p, stamp, rt, defer_migration=True, previous_release=self.previous_release)

    def image_ids(self, plan):
        if "sourcePlan" in plan:
            source = plan["sourcePlan"]
            need(hex64(source), "MODULE_PARENT_DRIFT")
            parent = Path(self.profile["journal"])
            directory = parent / source
            if "generation" in self.profile and not (directory / "plan.json").exists():
                directory = operation.reviewed.lock_path(self.profile)
                operation.reviewed.owner(directory, source)
            plan = read(directory / "plan.json")
            need(digest(plan) == source, "MODULE_PARENT_DRIFT")
        return {"candidateImageId": plan["ci"]["imageId"], "predecessorImageId": plan["oldImage"]}

    def issue_receipt(self, directory):
        module_receipt.attest(self.profile["receiptSigning"], directory, issue=True)

    def previous_release(self):
        """Read the last completion published under the executor lock for this module."""
        return self.completed_release(require_signature=True)

    def completed_release(self, *, require_signature):
        module = self.req["module"]
        pointer = self.path.parent / ("module-" + module + ".ready")
        require(pointer.is_file(), "MODULE_PREDECESSOR_RECEIPT_REQUIRED")
        tip = read(pointer)
        run_id, phase, source = tip["run"], tip["phase"], tip["planSha256"]
        require(isinstance(run_id, str) and run_id.isascii() and run_id.isdigit()
                and phase in ("apply", "migrate") and hex64(source), "MODULE_RECEIPT_DRIFT")
        directory = Path(self.profile["journal"]) / source
        require(not (directory / "return-intent.json").exists(), "MODULE_RECEIPT_RETURNED")
        if require_signature or "receiptSigning" in self.profile:
            module_receipt.attest(self.profile.get("receiptSigning"), directory)
        receipt = read(directory / "receipt.json")
        plan = read(directory / "plan.json")
        require(plan["module"] == module and plan["operation"] == "module-release"
                and digest(plan) == source, "MODULE_RECEIPT_DRIFT")
        history.ready_head(self.path.parent, module, source, plan, receipt, read, tip=tip)
        previous = {k: receipt[k] for k in ("planSha256", "successorCid", "successorFrameSha256")}
        previous["imageId"] = plan["ci"]["imageId"]
        if "fingerprintRun" in plan:
            previous["fingerprintRun"] = plan["fingerprintRun"]
        if "custody" in plan:
            previous["immutableFrameSha256"] = receipt["immutableFrameSha256"]
            path = RESTART_RECEIPTS / ("restart-" + source + ".json")
            if path.is_file():
                previous["restart"] = read(path)
        return previous

    def last_claim(self, live):
        parent = Path(self.profile["journal"])
        lock = parent / (self.req["module"] + ".lock")
        owner = lock / "owner.json"
        if owner.is_file():
            stamp = read(owner)["planSha256"]
        elif self.req["phase"] == "rollback":
            stamp = self.req["digest"]
        elif (self.path / "plan").is_file():
            proposal = read(self.path / "plan")
            stamp = proposal.get("plan", {}).get("sourcePlan", proposal.get("planSha256"))
        else:
            stamp = None
        if not hex64(stamp):
            # A crash can release the module lock before publishing the ready pointer.
            # For diagnostics only, match the live CID to its immutable CREATE receipt.
            cids = {row["cid"] for row in live.values() if isinstance(row, dict)}
            matches = []
            for receipt in parent.glob("*/created.json"):
                source = receipt.parent.name
                if hex64(source) and read(receipt)["cid"] in cids:
                    plan = read(receipt.parent / "plan.json")
                    if plan["module"] == self.req["module"] and digest(plan) == source:
                        matches.append(source)
            if len(matches) != 1:
                return "unobserved" if matches else "none"
            stamp, = matches
        directory = parent / stamp
        intents = [p for p in directory.glob("*.json") if p.name.endswith(("-intent.json", "-signal.json"))
                   or p.name in ("restore-start.json", "migration-review-consumed.json")]
        latest = max(intents, key=lambda p: (p.stat().st_mtime_ns, p.name), default=None)
        return latest.name if latest else "none"

    def execute(self, review):
        try:
            return self.execute_phase(review)
        except Exception as error:
            code = str(error) if isinstance(error, (Held, ReleaseHeld)) else operation.reason(error)
            live = recovery.residual(self.profile, self.runtime)
            try:
                claim = self.last_claim(live)
            except (OSError, ValueError, KeyError, TypeError, AttributeError, Held):
                claim = "unobserved"
            result = dict(status="HELD", reason=code, owner=self.req["module"], residual=live, lastClaim=claim)
            save(self.path / (self.req["phase"] + ".held"), result)
            residual = ",".join(f"{role}={row['state']}({row['cid']},nets={row['networks']})"
                                if isinstance(row, dict) else f"{role}={row}" for role, row in live.items())
            raise Held(f"{code} owner={self.req['module']} residual={residual} claim={claim}") from None

    def execute_phase(self, review):
        req, path = self.req, self.path
        phase = req["phase"]
        if req["module"] == "mcp" and phase in ("apply", "migrate", "rollback"):
            # A workflow crash can release the executor lock while Docker is
            # still committing on the current release's database.
            tip = path.parent / "module-mcp.ready"
            if tip.is_file():
                source = read(tip)["planSha256"]
                need(hex64(source), "MODULE_RECEIPT_DRIFT")
                for worker_phase in retention.COMMAND:
                    start = Path(self.profile["journal"]) / source / (worker_phase + ".start.json")
                    if start.is_file():
                        cid = read(start)["cid"]
                        need(hex64(cid), "RETENTION_WORKER_DRIFT")
                        worker = self.runtime.inspect(cid, missing=True)
                        need(worker is None or worker["State"]["Status"] == "exited" or operation.never_started(worker),
                             "RETENTION_WORKER_IN_FLIGHT")
        if phase in (retention.ADMIN, retention.BATCH):
            source = req["digest"]
            ready = self.completed_release(require_signature=False)
            need(source == ready["planSha256"], "RETENTION_PLAN_DRIFT")
            if phase == retention.BATCH:
                admin = read(path / (retention.ADMIN + ".result"))
                receipt_path = Path(self.profile["journal"]) / source / retention.RECEIPT
                need(admin["digest"] == source and admin["status"] == "VERIFIED" and receipt_path.is_file()
                     and read(receipt_path) == admin["retentionReview"], "RETENTION_RECEIPT_DRIFT")
            save(path / (phase + ".review"), {"request": req, "review": review})
            receipt = retention.run(self.profile, self.runtime, source, phase, ready)
            response = {"digest": source, "status": "VERIFIED" if phase == retention.ADMIN else "SUCCEEDED",
                        "retentionReview": receipt}
            save(path / (phase + ".result"), response)
            return response
        if phase == "rollback":
            claim = {"request": req, "review": review}
            if not same_review(path, "rollback", claim):
                save(path / "rollback.review", claim)
            result = self.reviewed_return() if operation.reviewed.enabled(self.profile) else return_operation.run(self.profile, req["digest"], self.runtime, recover=True)
            if result["status"] == "RETRY":
                save(path / "rollback.retry", result, replace=True)
                return {"status": "RETRY", "digest": req["digest"], "reason": result["reason"]}
            save(path / "rollback.result", result)
            need(result["status"] == "ROLLED_BACK", result.get("reason", "MODULE_RETURN_HELD"))
            response = {"digest": req["digest"], "status": result["status"]}
            if req["module"] == "mcp" and result.get("batchWriterFenced") is True:
                response["returnReceipt"] = {key: result[key] for key in
                    ("restoredCid", "predecessorImageId", "predecessorReadyHttp", "targetSchemaSha256",
                     "batchAdmissionsClosed", "batchQueueDrained", "batchWriterFenced")}
                response["returnReceipt"]["receiptSha256"] = digest(operation.receipt_identity(result))
            return response
        if phase == "plan":
            operation.confirm(path, "plan.review", {"request": req, "review": review})
            lock = Path(self.profile["journal"]) / (req["module"] + ".lock")
            operation.reviewed.retire_untouched(self.profile)
            if lock.exists():
                body = recovery.proposal(self.profile, self.runtime)
                proposal = {"status": "PLANNED", "planSha256": digest(body), "plan": body}
            else:
                prior = reconcile_history(path.parent, self.profile, req["module"],
                                          runtime=self.runtime, issue=self.issue_receipt)

                def previous():
                    # Recovery just verified this exact profile and running image.
                    # An unsigned receipt cannot be used to plan a different release.
                    if (prior.published and prior.plans[prior.head]["operation"] == history.RELEASE
                            and "receiptSigning" not in self.profile):
                        raise ReleaseHeld("ALREADY_INSTALLED")
                    return self.previous_release()

                proposal = operation.plan(self.profile, self.runtime, previous_release=previous)
                if prior.active and proposal["status"] == "PLANNED":
                    need(proposal["plan"]["oldCid"] == prior.active, "PREDECESSOR_CHANGED")
            if proposal["status"] == "RETRY":
                pending = dict(proposal, digest=req["digest"], automatic=True)
                save(path/"plan.retry", pending, replace=True)
                return pending
            save(path / "plan", proposal)
            need(proposal["status"] == "PLANNED", proposal.get("reason", "MODULE_PLAN_HELD"))
            response = {"digest": proposal["planSha256"], "status": "PLANNED", **self.image_ids(proposal["plan"]), **{k: proposal["plan"][k] for k in ("approvalLines",) if k in proposal["plan"]}}
            if retention.ADMIN in proposal["plan"]:
                response["retentionReview"] = proposal["plan"][retention.ADMIN]
            if "candidateReview" in proposal["plan"]:
                response["candidateReview"] = proposal["plan"]["candidateReview"]
            if "sourcePlan" in proposal["plan"]:
                response["sourcePlan"] = proposal["plan"]["sourcePlan"]
            if "migrations" in proposal["plan"]:
                response["databaseReview"] = {key: proposal["plan"][key] for key in
                    ("migrations", "migrationsSha256", "databaseSha256", "schemaSha256", "targetSchemaSha256")
                    if key in proposal["plan"]}
            return response
        approved = read(path / "plan.review")["request"]
        proposal = read(path / "plan")
        stamp = proposal["planSha256"]
        need(intent(req) == approved["digest"] == intent(approved)
             and stamp == digest(proposal["plan"]) and proposal["plan"]["profileSha256"] == operation.public_output.profile_binding(self.profile, proposal["plan"]),
             "MODULE_PARENT_DRIFT")
        image_ids = {}
        if phase == "apply":
            need(req["digest"] == stamp, "APPROVED_PLAN_DRIFT")
            image_ids = self.image_ids(proposal["plan"])
            claim = {"request": req, "review": review}
            if not same_review(path, "apply", claim, self.local_resume):
                save(path / "apply.review", claim)
            if "receiptSigning" in self.profile:
                module_receipt.signing_key(self.profile["receiptSigning"])
            if (not self.local_resume and (path / "apply.retry").is_file() and not read(path/"apply.retry").get("waiting")
                    and operation.reviewed.enabled(self.profile)
                    and ("sourcePlan" in proposal["plan"] or "generation" not in self.profile)):
                source = proposal["plan"].get("sourcePlan", stamp)
                need(read(path / "apply.retry")["planSha256"] == source, "MODULE_RETRY_DRIFT")
                resume = recovery.generation_resume if "generation" in self.profile else operation.reviewed.resume
                result = resume(self.profile, self.runtime, source)
            elif "sourcePlan" in proposal["plan"]:
                result = recovery.resume(self.profile, self.runtime, proposal["plan"])
            else:
                result = self.apply_candidate(stamp)
        else:
            stage = read(path / "apply.result")
            source = proposal["plan"].get("sourcePlan", stamp)
            need(read(path / "apply.review")["request"]["digest"] == stamp and stage["status"] == "GATED"
                 and stage["planSha256"] == source and req["digest"] == stage["migrationSha256"],
                 "APPROVED_MIGRATION_DRIFT")
            claim = {"request": req, "review": review}
            if not same_review(path, "migrate", claim, self.local_resume):
                save(path / "migrate.review", claim)
            if "receiptSigning" in self.profile:
                module_receipt.signing_key(self.profile["receiptSigning"])
            try:
                if self.local_resume and (Path(self.profile["journal"])/source/"rollback-intent.json").exists():
                    result = operation.reviewed.resume(self.profile, self.runtime, source)
                else:
                    result = operation.migrate(self.profile, source, req["digest"], self.runtime,
                                               recover=self.local_resume or "sourcePlan" in proposal["plan"]
                                               or (path / "migrate.retry").is_file())
            except ReleaseHeld as error:
                result = {"status": "HELD", "reason": str(error)}
        if result["status"] == "RETRY":
            save(path / (phase + ".retry"), result, replace=True)
            return {"status": "RETRY", "digest": req["digest"], "reason": result["reason"],
                    **({"automatic": True} if self.profile.get("sameSchema") else {})}
        save(path / (phase + ".result"), result)
        if "generation" in self.profile and result["status"] == "ROLLED_BACK":
            return {"status": "ROLLED_BACK", "digest": result["planSha256"]}
        if result["status"] not in ("READY", "GATED"):
            cause = result.get("reason", "MODULE_RELEASE_HELD")
            if result.get("rollback") == "ROLLED_BACK":
                cause += f" rollback=ROLLED_BACK cid={result['restoredCid']} HTTP={result['predecessorReadyHttp']}"
            rollback_reason = result.get("rollbackReason", cause)
            raise Held(rollback_reason if rollback_reason == cause else f"{rollback_reason} cause={cause}")
        if result["status"] == "GATED":
            stage = operation.read(Path(self.profile["journal"]) / result["planSha256"], "migration-plan.json")
            response = {"status": "GATED", "digest": result["migrationSha256"], **image_ids}
            if "flywayReview" in stage:
                proof = stage["flywayReview"]
                response["databaseReview"] = {k: proof[k] for k in ("before", "after", "pending")}
            return response
        source = result["planSha256"]
        need(source == proposal["plan"].get("sourcePlan", stamp) and hex64(source), "MODULE_RECEIPT_DRIFT")
        directory = Path(self.profile["journal"]) / source
        need(read(directory / "receipt.json") == result, "MODULE_RECEIPT_DRIFT")
        if "receiptSigning" in self.profile:
            self.issue_receipt(directory)
        save(path.parent / ("module-" + req["module"] + ".ready"),
             {"run": req["run"], "phase": phase, "planSha256": source}, replace=True)
        if "generation" in self.profile:
            from module_release.generation import release_ready
            release_ready(self.profile, directory)
        close_history(path.parent, self.profile, req["module"], source, result["successorCid"])
        response = {"status": result["status"], "digest": source, **image_ids}
        if retention.ADMIN in proposal["plan"]:
            response["retentionReview"] = proposal["plan"][retention.ADMIN]
        return response


from module_release.profile_options import validate_module_profiles

_ModuleInstall = ModuleInstall
_ModuleRelease = ModuleRelease


class ModuleInstall(_ModuleInstall):
    def __init__(self, cfg, root, req):
        if isinstance(req, dict):
            validate_module_profiles(req.get("module"), cfg, release=False, check=need)
        super().__init__(cfg, root, req)
        self.cfg = cfg
        self.key_path = cfg.get("fingerprintKeyFile")


    def execute(self, review):
        with operation.public_output.scope(self.profile, key_path=self.key_path):
            return super().execute(review)


class ModuleRelease(_ModuleRelease):
    def __init__(self, cfg, root, req):
        if isinstance(req, dict):
            validate_module_profiles(req.get("module"), cfg, release=True, check=need)
        super().__init__(cfg, root, req)
        self.key_path = cfg.get("fingerprintKeyFile")
        if operation.reviewed.enabled(self.profile):
            self.runtime.release_run = req["run"]
            if self.profile.get("sameSchema") and req["module"] == "mcp":
                self.runtime.release_worker = self.release_worker
            if "generation" in self.profile:
                self.runtime.migration_owner = self.migration_owner
                self.runtime.defer_ready_unlock = True

    def migration_owner(self, gated):
        """Recover the one consumed claim under the host lock. Never call consume again."""
        stamp = gated["migrationSha256"]
        need(hex64(stamp), "MODULE_APPROVAL_DRIFT")
        parent = self.path.parent
        target = parent / ("module-migrate-" + stamp)
        if not target.is_file():
            return None
        claim = read(target)
        request = claim.get("request", {})
        issuer = request.get("run")
        need(isinstance(issuer, str) and issuer.isascii() and issuer.isdigit()
             and hex64(claim.get("review")), "MODULE_APPROVAL_DRIFT")
        run = parent / issuer
        plan = read(run / "plan")
        digest_plan = plan["planSha256"]
        apply = read(run / "apply.review")
        req = apply["request"]
        need(plan["status"] == "PLANNED" and digest_plan == digest(plan["plan"])
             and plan["plan"].get("sourcePlan", digest_plan) == gated["planSha256"]
             and req["module"] == self.req["module"] and req["operation"] == "module-release"
             and req["phase"] == "apply" and req["run"] == issuer and req["digest"] == digest_plan
             and read(parent / ("module-apply-" + digest_plan)) == apply and hex64(apply["review"])
             and read(run / "plan.review")["request"] == dict(req, phase="plan", digest=intent(req))
             and read(run / "apply.result") == gated
             and request == dict(req, phase="migrate", digest=stamp), "MODULE_APPROVAL_DRIFT")
        phases = read(run / "approvals")
        need(phases in (["apply"], ["apply", "migrate"]), "MODULE_APPROVAL_DRIFT")
        # A claim is published before its per-run ledger and dispatch copy.
        # Complete only those projections of the same authenticated claim.
        if (run / "migrate.review").exists():
            need(read(run / "migrate.review") == claim, "MODULE_APPROVAL_DRIFT")
        if phases == ["apply"]:
            save(run / "approvals", ["apply", "migrate"], replace=True)
        operation.confirm(run, "migrate.review", claim)
        return issuer

    def execute(self, review, *, local_resume=False):
        if local_resume:
            phase = self.req["phase"]
            claim = dict(request=self.req, review=review)
            need(phase in ("apply", "migrate") and self.profile.get("sameSchema")
                 and read(self.path.parent/("module-"+phase+"-"+self.req["digest"])) == claim
                 and read(self.path/(phase+".review")) == claim
                 and not (self.path/(phase+".result")).exists(), "MODULE_APPROVAL_DRIFT")
            self.local_resume = self.runtime.local_resume = True
        with operation.public_output.scope(self.profile, self.req["run"], key_path=self.key_path):
            return super().execute(review)

    def reviewed_return(self):
        stamp = self.req["digest"]
        # Look up the already approved dispatch independently of the READY pointer.
        # A crash can leave the original result, pointer or signature unpublished.
        def approved_run(plan_digest):
            need(hex64(plan_digest), "MODULE_APPROVAL_DRIFT")
            claim = read(self.path.parent / ("module-apply-" + plan_digest))
            req = claim["request"]
            need(req["operation"] == "module-release" and req["module"] == self.req["module"] and
                 req["phase"] == "apply" and req["digest"] == plan_digest and hex64(claim["review"])
                 and req["run"].isascii() and req["run"].isdigit(), "MODULE_APPROVAL_DRIFT")
            run = self.path.parent / req["run"]
            proposal = read(run / "plan")
            need(read(run / "plan.review")["request"] == dict(req, phase="plan", digest=intent(req)) and
                 proposal["status"] == "PLANNED" and proposal["planSha256"] == digest(proposal["plan"]) == plan_digest
                 and proposal["plan"].get("sourcePlan", plan_digest) == stamp, "MODULE_APPROVAL_DRIFT")
            if (run / "apply.review").exists():
                need(read(run / "apply.review") == claim, "MODULE_APPROVAL_DRIFT")
            return run, proposal["plan"]

        original, plan = approved_run(stamp)

        def publishing_run(run_id):
            need(isinstance(run_id, str) and run_id.isascii() and run_id.isdigit(), "MODULE_APPROVAL_DRIFT")
            if run_id == original.name:
                return original
            recovery_plan = read(self.path.parent / run_id / "plan")
            run, _ = approved_run(recovery_plan["planSha256"])
            need(run.name == run_id, "MODULE_APPROVAL_DRIFT")
            return run

        def publish(body, receipt, returning):
            pointer = self.path.parent / ("module-" + self.req["module"] + ".ready")
            current = read(pointer) if pointer.exists() else None
            origin = receipt.get("releaseRun")
            run = publishing_run(origin)
            phase = "migrate" if "migrationSha256" in receipt else "apply"
            if phase == "migrate":
                stage = read(run / "apply.result")
                need(read(self.path.parent / ("module-migrate-" + receipt["migrationSha256"])) == read(run / "migrate.review"),
                     "MODULE_APPROVAL_DRIFT")
                need(stage["migrationSha256"] == receipt["migrationSha256"] == read(run / "migrate.review")["request"]["digest"]
                     and "migrate" in read(run / "approvals"), "MODULE_APPROVAL_DRIFT")
            need(body == plan, "MODULE_PARENT_DRIFT")
            target = run / (phase + ".result")
            unlock_failure = None
            if target.exists():
                published = read(target)
                if published != receipt:
                    reason = published.get("reason")
                    need(not returning and run.name == origin and
                         isinstance(reason, str) and reason.startswith("RELEASE_IO_OR_INPUT_ERROR/") and
                         (published == dict(receipt, status="HELD", reason=reason) or
                          phase == "migrate" and "generation" in self.profile and
                          published == dict(operation="module-release", status="HELD", planSha256=stamp, reason=reason)),
                         "MODULE_RECEIPT_DRIFT")
                    unlock_failure = published
            tip = {"run": run.name, "phase": phase, "planSha256": stamp}
            if current and current["planSha256"] == stamp and current["run"] != origin:
                # A recovery apply can republish an already durable READY from the original run.
                publisher = publishing_run(current["run"])
                need(current["phase"] == "apply" and read(publisher / "apply.result") == receipt,
                     "MODULE_RECEIPT_DRIFT")
                tip = current
            if current != tip:
                need(current is None or not returning and int(current["run"]) < int(run.name), "MODULE_RECEIPT_DRIFT")
            if "receiptSigning" in self.profile:
                directory = Path(self.profile["journal"]) / stamp
                operation.confirm(directory, "ready-before-signing.json", receipt)
                self.issue_receipt(directory)
            if unlock_failure:
                operation.confirm(run, phase + ".unlock-failure", unlock_failure)
                save(target, receipt, replace=True)
            else:
                operation.confirm(run, target.name, receipt)
            if current != tip:
                save(pointer, tip, replace=True)

        def published_receipt():
            pointer = self.path.parent / ("module-" + self.req["module"] + ".ready")
            tip = read(pointer) if pointer.is_file() else {}
            run = publishing_run(tip["run"]) if tip.get("planSha256") == stamp else original
            for phase in ("migrate", "apply"):
                path = run / (phase + ".result")
                if path.is_file():
                    result = read(path)
                    if result.get("status") == "READY":
                        return result
            return None

        return operation.reviewed.return_run(self.profile, stamp, self.runtime, publication=publish,
                                             approved_plan=plan, published_receipt=published_receipt)
