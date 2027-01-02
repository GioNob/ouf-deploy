"""Opt-in release and return journal. All callers hold the installation flock."""
from contextlib import contextmanager
import os
from pathlib import Path
import signal as signals
import tempfile

from . import operation as op
from . import dossier, frame, history, resilience
from .docker import Docker
from .config_delta import approval_lines, expected_after, validate_delta
from .contract import SHA, digest, matches, require
from .profile_options import reviewed as enabled

OWNER_LABEL = "ouf.release.plan"


def configured(p, old):
    return resilience.project(p, expected_after(old, p["configDelta"]) if "configDelta" in p else old)


def request(p, old, defaults):
    labels = frame.provenance_labels(p)
    require(OWNER_LABEL not in labels, "INVALID_PROVENANCE_LABELS")
    labels[OWNER_LABEL] = "0" * 64
    if "configDelta" in p:
        delta = validate_delta(p["configDelta"], p, p["module"], predecessor_mounts=old["Mounts"])
        require(not (p.get("candidate", {}).get("enableFlyway") and
                     any(row["name"] == "SPRING_FLYWAY_ENABLED" for row in delta.get("env", []))), "AMBIGUOUS_ENV")
    after = projected(p, old)
    if "persistentPathEnv" in p:
        op.check_persistent_paths(p, after)
    if "flyway" in p["migration"]:
        jar = op.PurePosixPath("/app", op.jar_name(p["gate"]["command"]))
        require(not any(jar.is_relative_to(m["Destination"]) for m in after["Mounts"]), "FLYWAY_JAR_SHADOWED")
    req = frame.request(after, p["ci"]["imageId"], labels, candidate=p.get("candidate"), image_defaults=defaults)
    removed = [r["name"] for r in p.get("configDelta", {}).get("env", []) if r["after"] is None]
    if removed:
        req["Env"] = [e for e in req["Env"] if e.partition("=")[0] not in removed] + removed
    return resilience.check_launch(p, req, defaults)


def stamp_request(req, root):
    req["Labels"][OWNER_LABEL] = root.name
    return req


def review_lines(p, plan):
    return dossier.lines(plan) + approval_lines(p["configDelta"], p.get("showValues", ())) + resilience.lines(p)


def bind_plan(p, body, old):
    body.update({**resilience.review(p), **dossier.review(p)}, createPlanLabel=OWNER_LABEL)
    if "configDelta" in p:
        body.update(configDeltaSha256=op.public_output.binding("configDelta", p["configDelta"]),
                    approvalLines=review_lines(p, body))
    # Re-planning after an interruption before stop may observe exactly the same generation.
    directory = Path(p["journal"])
    for previous in op.journal_history(directory, "", "return-receipt.json", lambda: digest(body)):
        body["previousReturn"] = previous
    return body, old


def lock_path(p):
    return Path(p["journal"]) / (p["module"] + ".lock")


def acquire(lock, stamp, plan):
    require(not lock.exists(), "OPERATION_IN_PROGRESS_OR_INTERRUPTED")
    private = Path(tempfile.mkdtemp(prefix=".prepare-", dir=lock.parent))
    op.record(private, "plan.json", plan)
    op.record(private, "owner.json", {"planSha256": stamp})
    os.rename(private, lock)
    op.sync_dir(lock.parent)


def owner(lock, stamp):
    # Atomic publication puts both bindings in the directory together.
    bindings = []
    if (lock / "owner.json").is_file():
        bindings.append(op.read(lock, "owner.json") == {"planSha256": stamp})
    if (lock / "plan.json").is_file():
        bindings.append(digest(op.read(lock, "plan.json")) == stamp)
    require(bindings and all(bindings), "LOCK_OWNER_UNPROVEN")


def cleanup(lock, stamp):
    directory = lock.with_name("." + lock.name + "-retired-" + stamp)
    if directory.exists():
        require(directory.is_dir() and {f.name for f in directory.iterdir()} <= {"owner.json", "plan.json"},
                "LOCK_CLEANUP_CHANGED")
        if (directory / "plan.json").exists():
            require(digest(op.read(directory, "plan.json")) == stamp, "LOCK_CLEANUP_CHANGED")
        if (directory / "owner.json").exists():
            require(op.read(directory, "owner.json") == {"planSha256": stamp}, "LOCK_CLEANUP_CHANGED")
        (directory / "plan.json").unlink(missing_ok=True)
        (directory / "owner.json").unlink(missing_ok=True)
        directory.rmdir()
        op.sync_dir(lock.parent)
    return directory


def unlock(lock, stamp):
    owner(lock, stamp)
    retired = cleanup(lock, stamp)
    os.rename(lock, retired)
    op.sync_dir(lock.parent)
    cleanup(lock, stamp)


def retire_untouched(p):
    """A release refused before touching the service must not prevent the next, corrected one."""
    lock = lock_path(p)
    if not (lock / "owner.json").is_file():
        return
    stamp = op.read(lock, "owner.json")["planSha256"]
    require(matches(SHA, stamp), "LOCK_OWNER_UNPROVEN")
    root = lock.parent / stamp
    if not (root / "receipt.json").is_file():
        return
    result = op.read(root, "receipt.json")
    if result.get("status") == "HELD" and result.get("planSha256") == stamp and history.no_effect(root, result):
        unlock(lock, stamp)


def apply(p, stamp, runtime, previous, defer):
    result = {"operation": "module-release", "status": "HELD", "planSha256": stamp}
    try:
        require(matches(SHA, stamp), "PLAN_DIGEST_REQUIRED")
        lock = lock_path(p)
        rt = runtime or op.Docker(p)
        root = lock.parent / stamp
        continuing = getattr(rt, "local_resume", False) is True and lock.exists()
        if continuing:
            owner(lock, stamp)
            require(not (root/"stop-intent.json").exists(), "PLAN_ALREADY_CONSUMED")
        else:
            require(not lock.exists(), "OPERATION_IN_PROGRESS_OR_INTERRUPTED")
            require(not root.exists(), "PLAN_ALREADY_CONSUMED")
        try:
            body, old = op.observe(p, rt, previous)
            require(digest(body) == stamp, "PLAN_CHANGED")
            if p.get("sameSchema") and p["module"] == "mcp":
                # Keep the potentially long image load outside the SQL fence.
                # No service journal or STOP until the database admits us.
                op.load_package(p, rt, body, lock.parent)
                rt.begin_admission(old)
        except Exception as exc:
            from .generation import transient
            if p.get("sameSchema") and (transient(exc) or op.reason(exc) == "PREDECESSOR_NOT_READY"):
                return dict(result, status="RETRY", reason=op.reason(exc), waiting=True)
            raise
        if not continuing:
            acquire(lock, stamp, body)
        root.mkdir(mode=0o700, exist_ok=continuing)
        op.sync_dir(root.parent)
        if "configDeltaSha256" in body:
            result.update(dossier.receipt(body))
        try:
            op.execute(p, rt, body, old, root, result, defer)
        except op.SignalRetry as exc:
            return dict(result, status="RETRY", reason=op.reason(exc))
        except Exception as exc:
            result["reason"] = op.reason(exc)
        publish_result(rt, root, result)
        if result["status"] == "READY" or result.get("rollback") == "ROLLED_BACK":
            unlock(lock, stamp)
        else:
            retire_untouched(p)
    except Exception as exc:
        result.update(status="HELD", reason=op.reason(exc))
    return result


def network_baseline(p, old, restoring):
    return old if restoring else projected(p, old)


def labels(p, stamp=None):
    labels = frame.provenance_labels(p)
    if enabled(p):
        lock = lock_path(p)
        labels[OWNER_LABEL] = stamp or (op.read(lock, "owner.json")["planSha256"] if (lock / "owner.json").exists()
                               else digest(op.read(lock, "plan.json")))
    return labels


def removals(p):
    return {row["name"] for row in p.get("configDelta", {}).get("env", ()) if row["after"] is None}


def defaults(p, image_defaults, restoring):
    removed = set() if restoring else removals(p)
    if removed:
        return dict(image_defaults, Env=[v for v in image_defaults.get("Env", ()) if v.partition("=")[0] not in removed])
    return image_defaults


def body_args(p, old, doc, image, config_image, restoring):
    if not restoring and ("generation" in p or "configDelta" in p or resilience.enabled(p)):
        old = projected(p, old)
        removed = removals(p)
        if removed:
            values = doc["Config"].get("Env") or []
            require(len({v.partition("=")[0] for v in values}) == len(values), "AMBIGUOUS_ENV")
            doc = dict(doc, Config=dict(doc["Config"], Env=[v for v in values if v not in removed]))
    return old, doc, image, config_image


def created(p, old, doc, root):
    frame.check_created_networks(projected(p, old), doc)
    if enabled(p):
        require(op.never_started(doc), "NEVER_STARTED_UNPROVEN")
        op.confirm(root, "create-proof.json", {"cid": doc["Id"], "stableFrameSha256": stable(doc)})


def stable(doc):
    host = dict(doc["HostConfig"])
    # Docker normalizes explicit false (CREATE) back to null on first start.
    if host.get("OomKillDisable") is False:
        host["OomKillDisable"] = None
    mounts = frame.frame_mounts(doc)
    return op.public_output.observed_binding("stable-frame", doc, [doc["Id"], doc["Image"], frame.configuration(doc), host, mounts, doc["Path"], doc["Args"]])


def endpoints(old, doc, *, candidate=False):
    before = old["NetworkSettings"]["Networks"]
    attached = doc["NetworkSettings"]["Networks"]
    require(attached.keys() <= before.keys(), "RESTORE_NETWORK_SET_CHANGED")
    for name, ep in attached.items():
        original = before[name]
        want = frame.endpoint(original)
        ipam = ep.get("IPAMConfig")
        require(ep.get("NetworkID") in ("", original["NetworkID"])
                and (ipam == want["IPAMConfig"] or not candidate and ipam == original.get("IPAMConfig"))
                and ep.get("IPAddress", "") in ("", original["IPAddress"])
                and ep.get("GlobalIPv6Address", "") in ("", original.get("GlobalIPv6Address", ""))
                and set(ep.get("Aliases") or ()) in (set(want["Aliases"]), set(want["Aliases"]) | {doc["Id"][:12]})
                and all(ep.get(k) == original.get(k) for k in ("Links", "GwPriority", "DriverOpts")), "ENDPOINT_DELTA")
    return attached


def attachments(p, old, doc, root):
    require(doc["RestartCount"] == old["RestartCount"], "RESTORE_GENERATION_CHANGED")
    if doc["State"]["Running"] and doc["State"]["StartedAt"] == old["State"]["StartedAt"]:
        require(frame.snapshot(old) == frame.snapshot(doc), "OLD_SERVICE_CHANGED")
    return endpoints(old, doc)


def first_start(doc):
    # A manual stop/start keeps both the CID and RestartCount. FinishedAt survives that start.
    require(doc["State"].get("FinishedAt") == "0001-01-01T00:00:00Z", "START_GENERATION_CHANGED")


def candidate_generation(root, cid, doc):
    first_start(doc)
    binding = {"cid": cid, "epoch": frame.epoch(doc), "generation": frame.snapshot(doc)}
    op.confirm(root, "candidate-epoch.json", binding)
    return binding["generation"]


def park_guard(p, rt, old, root, cid):
    if not enabled(p):
        return None

    def verify(doc):
        require(doc["Id"] == cid and doc["Name"] in (old["Name"], "/" + p["failedName"])
                and doc["RestartCount"] == 0 and (doc["Config"].get("Labels") or {}).get(OWNER_LABEL) == root.name,
                "RESTORE_SUCCESSOR_CHANGED")
        state = doc["State"]
        # Authenticate the immutable CREATE frame directly, including after detach.
        image = p["ci"]["imageId"]
        owned = dict(frame.provenance_labels(p), **{OWNER_LABEL: root.name})
        frame.check_body(*body_args(p, old, doc, image, image, False), created=op.never_started(doc),
                         labels=owned, image_defaults=defaults(p, rt.image_defaults(image), False),
                         candidate=p.get("candidate"))
        check_present(root, "create-proof.json", {"cid": cid, "stableFrameSha256": stable(doc)}, "RESTORE_SUCCESSOR_CHANGED")
        check_present(root, "start-intent.json", {"cid": cid}, "START_GENERATION_CHANGED")
        observed = frame.epoch(doc)
        binding = optional(root, "candidate-epoch.json")
        started = optional(root, "start-generation.json")
        signal = optional(root, "release-signal.json")
        park = optional(root, "park-epoch.json")
        if started is not None:
            require(started.get("cid") == cid and matches(SHA, started.get("generation"))
                    and started.get("startedAt") == observed[1], "START_GENERATION_CHANGED")
        if binding is not None:
            require(binding["cid"] == cid and binding["epoch"][:2] == observed[:2]
                    and binding["epoch"][3] == observed[3], "START_GENERATION_CHANGED")
            if started is not None:
                require(started["generation"] == binding["generation"], "START_GENERATION_CHANGED")
        if signal is not None:
            require(signal["cid"] == cid and signal["epoch"][:2] == observed[:2]
                    and signal["epoch"][3] == observed[3], "START_GENERATION_CHANGED")
        check_present(root, "park-epoch.json", {"cid": cid, "startedAt": observed[1]}, "START_GENERATION_CHANGED")
        if state["Running"]:
            first_start(doc)
            generation, _ = op.checked_generation(p, rt, old, cid, stamp=root.name)
            require(generation == frame.snapshot(doc)
                    and (started is None or started["generation"] == generation)
                    and (not binding or binding == {"cid": cid, "epoch": observed, "generation": generation})
                    and (not signal or signal["epoch"] == observed), "START_GENERATION_CHANGED")
        else:
            require(state["Pid"] == 0 and (op.never_started(doc) or state["Status"] == "exited"), "STOP_UNCONFIRMED")
            if not (op.never_started(doc) or binding or signal or park or started):
                # The first process may have exited before the first inspect.
                # This evidence authorizes isolation only, never a new START.
                require("generation" in p and observed[1] and observed[1] != "0001-01-01T00:00:00Z"
                        and optional(root, "created.json") == {"cid": cid}
                        and optional(root, "create-proof.json") == {"cid": cid, "stableFrameSha256": stable(doc)}
                        and optional(root, "start-intent.json") == {"cid": cid}
                        and not (root / "migration-plan.json").exists(), "START_GENERATION_UNCONFIRMED")
            endpoints(projected(p, old), doc, candidate=True)
        return doc
    return verify


def parking(p, rt, old, root, cid):
    guard = park_guard(p, rt, old, root, cid)
    if guard is None:
        return None

    def verify(doc):
        guard(doc)
        op.confirm(root, "park-epoch.json", {"cid": cid, "startedAt": doc["State"]["StartedAt"]})
        # Docker stop accepts a CID only. Re-read after all proof checks and journal I/O.
        latest = rt.inspect(cid)
        require(frame.epoch(latest) == frame.epoch(doc) and all(latest["State"].get(key) == doc["State"].get(key)
                for key in ("Running", "Status", "FinishedAt")),
                "START_GENERATION_CHANGED")
        return latest
    return verify


def optional(root, name):
    if (root / name).is_file():
        return op.read(root, name)
    return None


def check_present(root, name, expected, reason):
    if (root / name).is_file():
        require(op.read(root, name) == expected, reason)


def save_frame(root, saved, plan):
    # Docker cannot report detached endpoints. Retain their authenticated
    # preimage and the approved plan together before the first stop.
    op.confirm(root, "baseline.private.json", saved)
    op.confirm(root, "return-frame.json", {"baseline": saved, "plan": plan})


def return_state(p, rt, old, root, plan, receipt=None):
    """Select both CIDs from the reserved Docker names under the installation lock."""
    service, retained, failed = (rt.inspect(p[key], missing=True) for key in ("container", "retainedName", "failedName"))
    cid = plan["oldCid"]
    require(old["Id"] == cid and old["Image"] == plan["oldImage"] and frame.snapshot(old) == plan["oldFrameSha256"],
            "RETURN_BASELINE_CHANGED")
    require(retained is None or retained["Id"] == cid, "CUSTODY_NAME_OCCUPIED")
    predecessor = next((doc for doc in (service, retained) if doc and doc["Id"] == cid), None)
    require(predecessor is not None and stable(predecessor) == stable(old), "RESTORE_IDENTITY_CHANGED")
    attachments(p, old, predecessor, root)
    if predecessor["State"]["StartedAt"] != old["State"]["StartedAt"]:
        require(predecessor["Name"] == old["Name"], "RESTORE_GENERATION_CHANGED")
    candidates = rt.owned_containers(OWNER_LABEL, root.name)
    candidates.update(doc["Id"] for doc in (service, failed) if doc and doc["Id"] != cid)
    require(cid not in candidates and len(candidates) <= 1, "IMMEDIATE_SUCCESSOR_CHANGED")
    successor = next(iter(candidates), None)
    candidate = rt.inspect(successor) if successor else None
    return_compatible(p, root, candidate, rt)
    check_present(root, "stop-intent.json", {"cid": cid}, "STOP_CLAIM_CHANGED")
    check_present(root, "create-intent.json", {"requestSha256": plan["requestSha256"]}, "RECOVERY_CREATE_CHANGED")
    check_present(root, "created.json", {"cid": successor}, "RECOVERY_CREATE_CHANGED")
    if candidate:
        require(matches(SHA, successor), "CREATE_ID_UNCONFIRMED")
        rt.candidate_cid = successor
        park_guard(p, rt, old, root, successor)(candidate)
    else:
        require(not (root / "create-proof.json").exists(), "CREATE_OWNERSHIP_UNCONFIRMED")
    if receipt and receipt["status"] == "READY":
        require(successor and successor == receipt["successorCid"], "IMMEDIATE_SUCCESSOR_CHANGED")
        if candidate["State"]["Running"]:
            require(frame.snapshot(candidate) == receipt["successorFrameSha256"], "IMMEDIATE_SUCCESSOR_CHANGED")
        recorded = optional(root, "candidate-epoch.json")
        if recorded:
            require(recorded["generation"] == receipt["successorFrameSha256"], "IMMEDIATE_SUCCESSOR_CHANGED")
    return successor


def check_binds(p, rt=None, doc=None):
    from .frame_spec import validate_bind
    for bind in p.get("configDelta", {}).get("binds", ()):
        validate_bind(bind, p)
        if doc is not None:
            rt.verify_mounted_bind(doc, bind)


def release_gate(check, p, rt, old, cid, restoring):
    generation, checked = check(p, rt, old, cid, restoring)
    if not restoring and p.get("configDelta", {}).get("binds"):
        check_binds(p, rt, checked())
    return generation, checked


@contextmanager
def prepared_signal(rt, checked):
    """Keep the verified task pinned across the caller's journal write and send."""
    if not isinstance(rt, Docker):
        yield rt.signal, checked()["Id"]
        return
    # Pin the task before the final CID, epoch, argv and installed-handler checks.
    doc = checked()
    fd = os.pidfd_open(doc["State"]["Pid"])
    try:
        require(rt.process(checked(), gated=True), "GATE_CHANGED")
        yield signals.pidfd_send_signal, fd, signals.SIGUSR1
    finally:
        os.close(fd)


def signal(rt, checked, *, before_send=None):
    with prepared_signal(rt, checked) as (send, *args):
        if before_send:
            before_send()
        send(*args)


def recycle_edge(root, cycle):
    claim = optional(cycle, "restore-recycle.json")
    for child in root.glob("restore-after-*"):
        origin = optional(child, "origin.json")
        if origin and origin["parent"] == cycle.name:
            edge = origin["generation"]
            require(child.name == "restore-after-" + digest(edge) and claim in (None, edge), "RESTORE_GENERATION_CHANGED")
            claim = edge
    return claim


def restore_start(p, rt, old, root, *, allow_recycle=True):
    cid = old["Id"]
    cycle = root
    before = old["State"]["StartedAt"]
    # Each recycle is an immutable edge from a proven generation to its successor.
    seen = set()
    while (claim := recycle_edge(root, cycle)) is not None:
        require(cycle not in seen, "RESTORE_GENERATION_CHANGED")
        seen.add(cycle)
        require(claim["epoch"][0] == cid and claim["epoch"][1] != before, "RESTORE_GENERATION_CHANGED")
        check_present(cycle, "restore-generation.json", claim, "RESTORE_GENERATION_CHANGED")
        check_present(cycle, "restore-signal.json", {"cid": cid, "epoch": claim["epoch"]}, "RESTORE_GENERATION_CHANGED")
        next_cycle = root / ("restore-after-" + digest(claim))
        next_cycle.mkdir(mode=0o700, exist_ok=True)
        op.confirm(next_cycle, "origin.json", {"parent": cycle.name, "generation": claim})
        doc = rt.inspect(cid)
        if doc["State"]["StartedAt"] == claim["epoch"][1] and doc["State"]["Running"]:
            require(frame.snapshot(doc) == claim["generation"], "RESTORE_GENERATION_CHANGED")
            if not rt.process(doc, gated=True):
                for _ in range(p["readiness"]["attempts"]):
                    status = op.ready_status(rt, doc, p["readiness"])
                    if status:
                        op.confirm(cycle, "recycle-ready.json", claim)
                        return status
                    rt.pause()
                raise op.Held("PREDECESSOR_READINESS_NOT_UP")
            require(not (cycle / "recycle-ready.json").exists(), "RESTORE_GENERATION_CHANGED")
            rt.stop(cid)
        before = claim["epoch"][1]
        cycle = next_cycle
        op.sync_dir(root)
    doc = rt.inspect(cid)
    if not doc["State"]["Running"]:
        frame.check_body(old, doc, old["Image"], old["Config"]["Image"])
        require(doc["Id"] == cid and doc["Name"] == old["Name"] and doc["RestartCount"] == old["RestartCount"],
                "RESTORE_IDENTITY_CHANGED")
        require(doc["State"]["Pid"] == 0 and doc["State"]["StartedAt"] == before and
                not (cycle / "restore-generation.json").exists(), "RESTORE_GENERATION_CHANGED")
        require(set(endpoints(old, doc)) == set(old["NetworkSettings"]["Networks"]), "NETWORK_SET_CHANGED")
        op.confirm(cycle, "restore-stop-epoch.json", stop_epoch(doc))
        intent = {"cid": cid, "startedAt": before}
        if optional(cycle, "restore-start.json") != intent:  # Existing v1 intent has no finish timestamp.
            op.confirm(cycle, "restore-start.json", dict(intent, **stop_epoch(doc)))
        rt.start(cid)
    start = optional(cycle, "restore-start.json")
    if start is not None:
        require(start.get("cid") == cid and start.get("startedAt") == before, "RESTORE_GENERATION_CHANGED")
    generation, checked = op.checked_generation(p, rt, old, cid, restoring=True)
    doc = checked()
    proof = {"epoch": frame.epoch(doc), "generation": generation}
    require(proof["epoch"][1] != before and doc["RestartCount"] == old["RestartCount"], "RESTORE_GENERATION_CHANGED")
    if (cycle / "restore-stop-epoch.json").exists():
        require(op.read(cycle, "restore-stop-epoch.json") == stop_epoch(doc), "RESTORE_GENERATION_CHANGED")
    else:
        # A surviving generation record can prove the epoch if its stop record was lost.
        require((cycle / "restore-generation.json").is_file() or start and start.get("finishedAt") == stop_epoch(doc)["finishedAt"],
                "RESTORE_GENERATION_UNCONFIRMED")
    op.confirm(cycle, "restore-generation.json", proof)
    signal_claim = {"cid": cid, "epoch": proof["epoch"]}
    if (cycle / "restore-signal.json").exists() or (cycle / "restore-dispatch.json").exists():
        check_present(cycle, "restore-dispatch.json", signal_claim, "RESTORE_GENERATION_CHANGED")
        op.confirm(cycle, "restore-signal.json", signal_claim)
    else:
        gate, _ = op.waiting_gate(p, rt, old, cid, restoring=True)
        require(gate == generation and rt.process(checked(), gated=True), "GATE_CHANGED")
        op.record(cycle, "restore-signal.json", signal_claim)
        op.confirm(cycle, "restore-dispatch.json", signal_claim)
        signal(rt, checked)
    for _ in range(p["readiness"]["attempts"]):
        status = op.ready_status(rt, checked(), p["readiness"])
        if status:
            return status
        rt.pause()
    require(rt.process(checked(), gated=True), "PREDECESSOR_READINESS_NOT_UP")
    op.confirm(cycle, "restore-recycle.json", proof)
    # Retry from the durable edge under a fresh review if the replacement gate fails too.
    require(allow_recycle, "PREDECESSOR_READINESS_NOT_UP")
    return restore_start(p, rt, old, root, allow_recycle=False)


def stop_epoch(doc):
    finished = doc["State"].get("FinishedAt")
    require(isinstance(finished, str) and finished and finished != "0001-01-01T00:00:00Z",
            "RESTORE_GENERATION_UNCONFIRMED")
    return {"cid": doc["Id"], "finishedAt": finished}


def restored(p, rt, old, cid, root, plan):
    doc = rt.inspect(p["container"])
    require(doc["Id"] == old["Id"] and doc["State"]["Running"], "RESTORE_IDENTITY_CHANGED")
    _, checked = op.checked_generation(p, rt, old, old["Id"], restoring=True)
    if doc["State"]["StartedAt"] == old["State"]["StartedAt"]:
        require(frame.snapshot(doc) == plan["oldFrameSha256"], "OLD_SERVICE_CHANGED")
    else:
        cycle = root
        seen = set()
        while (edge := recycle_edge(root, cycle)) is not None:
            require(cycle not in seen, "RESTORE_GENERATION_CHANGED")
            seen.add(cycle)
            if edge["epoch"] == frame.epoch(doc):
                break
            cycle = root / ("restore-after-" + digest(edge))
        proof = {"epoch": frame.epoch(doc), "generation": frame.snapshot(doc)}
        generation = optional(cycle, "restore-generation.json")
        require(generation == proof or generation is None and optional(cycle, "restore-stop-epoch.json") == stop_epoch(doc),
                "RESTORE_GENERATION_CHANGED")
        check_present(cycle, "restore-signal.json", {"cid": old["Id"], "epoch": proof["epoch"]}, "RESTORE_GENERATION_CHANGED")
    if cid:
        parked = park_guard(p, rt, old, root, cid)(rt.inspect(cid))
        require(parked["Name"] == "/" + p["failedName"] and not parked["State"]["Running"]
                and not parked["NetworkSettings"]["Networks"], "PARK_UNCONFIRMED")
    status = restored_status(p, rt, old, root, checked)
    require(status, "PREDECESSOR_READINESS_NOT_UP")
    return {"status": "ROLLED_BACK", "planSha256": root.name, "restoredCid": old["Id"],
            "predecessorReadiness": "UP", "predecessorReadyHttp": status,
            **({"configDeltaSha256": plan["configDeltaSha256"]} if "configDelta" in p else {})}


def confirm_return(root, cid, stamp):
    intent = {"cid": cid, "planSha256": stamp}
    if cid and (root / "return-intent.json").is_file() and op.read(root, "return-intent.json") == dict(intent, cid=None):
        op.confirm(root, "late-create.json", intent)
    else:
        op.confirm(root, "return-intent.json", intent)


def restore_release(p, stamp, runtime, *, publication=None, approved_plan=None, published_receipt=None):
    from .profile_options import reviewed_return_allowed
    require(matches(SHA, stamp) and reviewed_return_allowed(p), "INVALID_RETURN_PLAN")
    lock = lock_path(p)
    root = lock.parent / stamp
    result = {"planSha256": stamp, "status": "HELD"}
    try:
        op.validate(p) if "generation" in p else op.validate_profile_options(p)
        if lock.exists():
            owner(lock, stamp)
        if (root / "plan.json").exists():
            plan = op.read(root, "plan.json")
        else:
            locked = optional(lock, "plan.json")
            plan = approved_plan or (locked if locked and "oldCid" in locked else None)
            if plan is None:
                plan = (optional(root, "return-frame.json") or {}).get("plan")
        require(plan and digest(plan) == stamp and plan["module"] == p["module"] and
                plan["profileSha256"] == op.public_output.profile_binding(p, plan) and plan["createPlanLabel"] == OWNER_LABEL, "RETURN_PLAN_CHANGED")
        if "configDelta" in p:
            require(plan.get("configDeltaSha256") == op.public_output.binding("configDelta", p["configDelta"]), "RETURN_PLAN_CHANGED")
        rt = runtime or op.Docker(p)
        if (root / "baseline.private.json").is_file():
            old = op.load_predecessor(p, rt, root)
        else:
            live = rt.inspect(plan["oldCid"])
            saved = optional(root, "return-frame.json")
            old = dict(live, **saved["baseline"]) if saved else live
        receipt = optional(root, "receipt.json")
        missing_receipt = receipt is None
        if missing_receipt and published_receipt:
            receipt = published_receipt()
        if missing_receipt and receipt is None and (root / "receipt.ed25519").exists():
            receipt = optional(root, "ready-before-signing.json")
        require(receipt or not (root / "receipt.ed25519").exists(), "RETURN_RECEIPT_CHANGED")
        returning = (root / "return-intent.json").is_file()
        if receipt:
            require(receipt.get("operation") == "module-release" and receipt.get("planSha256") == stamp
                    and receipt.get("predecessorCid") == old["Id"]
                    and receipt.get("configDeltaSha256") == plan.get("configDeltaSha256"), "RETURN_RECEIPT_CHANGED")
        cid = return_state(p, rt, old, root, plan, receipt)
        if receipt and receipt["status"] == "READY":
            require(receipt.get("readiness") == "UP" and receipt.get("readyHttp") in p["readiness"]["acceptStatus"],
                    "RETURN_RECEIPT_CHANGED")
            if missing_receipt:
                op.confirm(root, "receipt.json", receipt)
            if publication:
                publication(plan, receipt, returning)
            if "receiptSigning" in p:
                import module_receipt
                module_receipt.attest(p["receiptSigning"], root)
        else:
            if receipt:
                require(receipt.get("status") == "HELD" and bool(receipt.get("reason"))
                        and not (root / "receipt.ed25519").exists(), "RETURN_RECEIPT_CHANGED")
        if (root / "return-receipt.json").exists():
            op.confirm(root, "plan.json", plan)
            verify_restore_schema(p, rt, old, root)
            confirm_return(root, cid, stamp)
            final = restored(p, rt, old, cid, root, plan)
            saved = op.read(root, "return-receipt.json")
            require(saved.get("predecessorReadyHttp") in p["readiness"]["acceptStatus"] and
                    dict(final, predecessorReadyHttp=saved["predecessorReadyHttp"], **op.event_fields(saved)) == saved, "RETURN_RECEIPT_CHANGED")
            if lock.exists():
                unlock(lock, stamp)
            else:
                cleanup(lock, stamp)
            return saved
        if not lock.exists():
            acquire(lock, stamp, plan)
        root.mkdir(mode=0o700, exist_ok=True)
        op.sync_dir(root.parent)
        op.confirm(root, "plan.json", plan)
        if cid:
            op.confirm(root, "created.json", {"cid": cid})
        if (root / "rollback-intent.json").exists():
            require(op.read(root, "rollback-intent.json") == {"cid": old["Id"]}, "RETURN_INTENT_CHANGED")
        confirm_return(root, cid, stamp)
        op.restore(p, rt, old, cid, root)
        final = restored(p, rt, old, cid, root, plan)
        op.stamp_event(final)
        op.confirm(root, "return-receipt.json", final)
        unlock(lock, stamp)
        return final
    except Exception as exc:
        result["reason"] = op.reason(exc)
        if "generation" in p:
            from .generation import transient
            if transient(exc):
                result["status"] = "RETRY"
        return result


def rollback(p, rt, old, root, result, exc):
    result.update(status="HELD", reason=op.reason(exc), rollback="HELD")
    try:
        plan = op.read(root, "plan.json")
        require(digest(plan) == root.name, "RETURN_PLAN_CHANGED")
        op.confirm(root, "rollback-intent.json", {"cid": old["Id"]})
        cid = return_state(p, rt, old, root, plan)
        if cid:
            result["successorCid"] = cid
        status = op.restore(p, rt, old, cid, root)
        if p.get("sameSchema"):
            op.verify_flyway_return(p, rt, old, root)
            op.verify_database(p, rt, old, root)
            parked = rt.inspect(cid)
            require(parked["Id"] == cid and parked["Name"] == "/" + p["failedName"]
                    and not parked["State"]["Running"] and not parked["NetworkSettings"]["Networks"],
                    "PARK_UNCONFIRMED")
            proof = dict(cid=cid, name=p["failedName"], isolated=True,
                         databaseSha256=plan.get("databaseSha256") or digest(plan["flywayBaseline"]),
                         restored=op.read(root, "restore-generation.json"))
            op.confirm(root, "return-proof.json", proof)
            result["returnProofSha256"] = digest(proof)
        result.update(rollback="ROLLED_BACK", restoredCid=old["Id"], predecessorReadiness="UP", predecessorReadyHttp=status)
    except Exception as failure:
        result["rollbackReason"] = op.reason(failure)


def verify_shared_schema(p, rt, old, root):
    if enabled(p) and "database" in p["migration"]:
        receipt = optional(root, "receipt.json") or {}
        if receipt.get("status") == "READY":
            baseline = op.database_baseline(lambda: op.read(root, "database.private.json"))
            require(digest(baseline) == op.read(root, "plan.json")["databaseSha256"], "DATABASE_BASELINE_CHANGED")
        elif not (root / "database.private.json").is_file():
            return
    if not enabled(p) or p["migration"]["mode"] == "none":
        op.verify_database(p, rt, old, root)
        op.verify_flyway_return(p, rt, old, root)


def return_compatible(p, root, candidate=None, rt=None):
    migration = p["migration"]
    if "generation" in p or migration["rollbackCompatible"] is True:
        return
    if migration["mode"] == "none":
        raise op.Held("MIGRATION_ROLLBACK_BLOCKED")
    if migration["mode"] == "dedicated":
        possible = any((root / name).exists() for name in ("migration-intent.json", "migration-complete.json",
                                                        "migration-review-consumed.json", "release-signal.json"))
    else:
        ready = (root / "receipt.json").is_file() and op.read(root, "receipt.json").get("status") == "READY"
        possible = any((root / name).exists() for name in ("release-signal.json", "migration-review-consumed.json")) or ready
    if candidate is not None and not op.never_started(candidate):
        # A dedicated exec can commit while PID 1 is still gated. Spring can
        # migrate once the gate is released. An exited process cannot prove either outcome.
        possible |= (migration["mode"] == "dedicated" or not candidate["State"]["Running"]
                     or not rt.process(candidate, gated=True))
    require(not possible, "MIGRATION_ROLLBACK_BLOCKED")


def forward_open(root):
    require(not any((root / name).exists() for name in ("return-intent.json", "rollback-intent.json")),
            "REVIEWED_RETURN_REQUIRED")


def forward_stage(p, root, stamp):
    if enabled(p):
        forward_open(root)
        owner(lock_path(p), stamp)
    return op.read(root, "migration-plan.json")


def signal_file(p, root, restoring):
    if not restoring and enabled(p):
        forward_open(root)
    return "restore-signal.json" if restoring else "release-signal.json"


def before_start(p, root, cid):
    check_binds(p)
    require(op.read(root, "create-proof.json")["cid"] == cid, "CREATE_ID_UNCONFIRMED")
    op.confirm(root, "start-intent.json", {"cid": cid})


def started(rt, root, cid, generation):
    doc = rt.inspect(cid)
    require(candidate_generation(root, cid, doc) == generation, "START_GENERATION_CHANGED")
    op.record(root, "start-generation.json", {"cid": cid, "generation": generation, "startedAt": doc["State"]["StartedAt"]})


def start_proof(cid, doc, *, include_epoch):
    proof = {"cid": cid, "generation": frame.snapshot(doc)}
    if include_epoch:
        proof["startedAt"] = doc["State"]["StartedAt"]
    return proof


def resume(p, rt, stamp):
    root = Path(p["journal"]) / stamp
    require(not (root / "return-intent.json").exists(), "REVIEWED_RETURN_REQUIRED")
    owner(lock_path(p), stamp)
    plan = op.read(root, "plan.json")
    old = op.load_predecessor(p, rt, root)
    receipt = op.read(root, "receipt.json") if (root / "receipt.json").exists() else {}
    local = getattr(rt, "local_resume", False) is True
    if local:
        require(digest(plan) == stamp and op.read(root, "stop-intent.json") == {"cid": old["Id"]},
                "STOP_CLAIM_CHANGED")
    require(frame.snapshot(old) == plan["oldFrameSha256"] and old["Id"] == plan["oldCid"], "RETURN_BASELINE_CHANGED")
    cid = return_state(p, rt, old, root, plan)
    if receipt.get("status") == "READY":
        require(receipt.get("successorCid") == cid and receipt["predecessorCid"] == old["Id"] and
                receipt["planSha256"] == stamp and receipt.get("configDeltaSha256") == plan.get("configDeltaSha256")
                and receipt["successorFrameSha256"] == frame.snapshot(rt.inspect(cid)), "RECOVERY_RECEIPT_CHANGED")
        op.retained(p, rt, old)
        require(op.ready(rt, rt.inspect(cid), p["readiness"]), "TERMINAL_READINESS_CHANGED")
        if "receiptSigning" in p and (root / "receipt.ed25519").exists():
            import module_receipt
            module_receipt.attest(p["receiptSigning"], root)
        unlock(lock_path(p), stamp)
        return receipt
    result = {"operation": "module-release", "planSha256": stamp, "status": "HELD", "predecessorCid": old["Id"]}
    if "configDelta" in p:
        result.update(dossier.receipt(plan))
    if cid:
        result["successorCid"] = cid
    if (not receipt and cid and (root / "migration-plan.json").is_file() and rt.inspect(cid)["State"]["Running"]
            and not (root / "rollback-intent.json").exists()):
        stage = op.read(root, "migration-plan.json")
        require(stage["cid"] == cid and stage["generation"] == frame.snapshot(rt.inspect(cid)) and
                stage["planSha256"] == stamp and stage["profileSha256"] == op.public_output.binding("profile", p), "MIGRATION_PLAN_CHANGED")
        result.update(status="GATED", migrationSha256=op.public_output.migration_binding(stage))
        op.confirm(root, "stage.json", result)
        return result
    started = (root/"start-generation.json").is_file()
    if (not receipt and not (root/"rollback-intent.json").exists()
            and (local and not started or started and cid and rt.inspect(cid)["State"]["Running"])):
        if started:
            op.retained(p, rt, old)
        else:
            require(not cid or (root/"create-intent.json").is_file(), "RECOVERY_CREATE_CHANGED")
            req = op.candidate_request(p, rt, old, plan)
            if p["module"] == "mcp" and rt.inspect(old["Id"])["State"]["Running"]:
                rt.begin_admission(old)
            op.verify_database(p, rt, old, root)
            op.verify_before_stop(p, rt, old, plan, req, root)
        try:
            if not started:
                op.switch_candidate(p, rt, old, plan, req, root, result, continuing=True, new=cid)
                cid = result["successorCid"]
            op.finish_apply(p, rt, plan, old, cid, root, result, True)
        except op.SignalRetry as exc:
            return dict(result, status="RETRY", reason=op.reason(exc))
        except Exception as exc:
            rollback(p, rt, old, root, result, exc)
        publish_result(rt, root, result)
        if result["status"] == "READY" or result.get("rollback") == "ROLLED_BACK":
            unlock(lock_path(p), stamp)
        return result
    if local and cid:
        if (root/"stage.json").exists():
            result["migrationSha256"] = op.read(root, "stage.json")["migrationSha256"]
        rollback(p, rt, old, root, result, op.Held("INTERRUPTED_RELEASE_RESTORED"))
        publish_result(rt, root, result)
        if result.get("rollback") == "ROLLED_BACK":
            unlock(lock_path(p), stamp)
        return result
    final = return_run(p, stamp, rt)
    require(final["status"] == "ROLLED_BACK", final.get("reason", "RESTORE_FAILED"))
    return dict(result, rollback="ROLLED_BACK", restoredCid=old["Id"], predecessorReadiness="UP",
                predecessorReadyHttp=final["predecessorReadyHttp"], reason="INTERRUPTED_RELEASE_RESTORED")


def first_inspect(rt, cid, restoring):
    if not restoring:
        rt.candidate_cid = cid
    return rt.inspect(cid)


def predecessor_guard(old):
    def verify(doc):
        require(doc["Id"] == old["Id"] and doc["Name"] == old["Name"] and stable(old) == stable(doc)
                and doc["State"]["StartedAt"] == old["State"]["StartedAt"]
                and doc["RestartCount"] == old["RestartCount"], "PRE_STOP_DRIFT")
        if doc["State"]["Running"]:
            require(frame.snapshot(doc) == frame.snapshot(old), "PRE_STOP_DRIFT")
        else:
            endpoints(old, doc)
        return doc
    return verify


def recovery_review(p, root, body, proposal, old):
    if "configDelta" in p:
        delta = p["configDelta"]
        require(op.public_output.binding("configDelta", delta) == body["configDeltaSha256"], "RECOVERY_PROFILE_CHANGED")
        proposal["approvalLines"] = review_lines(p, body)
    for claim in root.glob("restore-after-*/*.json"):
        name = claim.relative_to(root).as_posix()
        proposal["journal"][name] = op.public_output.journal_binding(name, op.read(claim.parent, claim.name))
    return {**resilience.review(p), **proposal}


def reconnect_and_start(p, rt, old, root, attached):
    networks = old["NetworkSettings"]["Networks"]
    primary = old["HostConfig"].get("NetworkMode")
    for name in sorted(networks, key=lambda n: n != primary):
        if name not in attached:
            ep = networks[name]
            rt.connect(old["Id"], ep["NetworkID"], frame.endpoint(ep))
    return restore_start(p, rt, old, root)


def publish_result(rt, root, result):
    if result["status"] == "READY" and hasattr(rt, "release_run"):
        result["releaseRun"] = rt.release_run
    op.stamp_event(result)
    op.confirm(root, "stage.json" if result["status"] == "GATED" else "receipt.json", result)


from .public_output import release_output


@release_output
def return_run(p, stamp, runtime, **publication):
    if "generation" in p:
        from .generation import run
        return run(p, stamp, runtime, returning=True, **publication)
    return restore_release(p, stamp, runtime, **publication)


def projected(p, old):
    after = configured(p, old)
    if "generation" in p:
        from .generation import project
        return project(p, after)
    return after


def verify_restore_schema(p, rt, old, root):
    if "generation" in p:
        from .generation import verify_origin
        return verify_origin(p, rt, old, op.read(root, "plan.json"))
    return verify_shared_schema(p, rt, old, root)


def restored_status(p, rt, old, root, checked):
    status = op.ready_status(rt, checked(), p["readiness"])
    if "generation" in p:
        verify_restore_schema(p, rt, old, root)
    return status
