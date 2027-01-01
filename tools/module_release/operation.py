"""Typed module-release entry points. Caller authenticates phase and owns the installation lock."""

from contextvars import ContextVar
from datetime import datetime, timezone
import json
import os
from pathlib import Path, PurePosixPath
import tempfile

from . import flyway, postgres, resilience, reviewed, public_output
from .contract import (CI_COORDINATES, INGESTION_STARTUP_FLAGS, MCP_CI_COORDINATES, Held, SHA, diagnostic,
                       digest, jar_name, matches, package, require, validate)
from .docker import Docker
from .persistent_paths import check_persistent_paths
from .frame import (baseline, check_body, check_created_networks, check_live_networks, endpoint, epoch, merge_image,
                    provenance_labels, request, snapshot)


class EffectDenied(Held):
    """The enclosing approval expired before dispatch."""


effect_guard = ContextVar("effect_guard", default=None)


def before_effect():
    guard = effect_guard.get()
    if guard is not None:
        guard()


def reason(exc):
    return str(exc) if isinstance(exc, Held) else diagnostic("RELEASE_IO_OR_INPUT_ERROR", exc)


def ready_status(rt, doc, contract, *, path=None):
    if not rt.process(doc, gated=False):
        return None
    status, body = rt.probe(doc) if path is None else rt.probe(doc, path)
    if status not in contract["acceptStatus"]:
        return None
    if "jsonStatus" in contract:
        try:
            value = json.loads(body)
        except (ValueError, UnicodeError, RecursionError):
            return None
        if not isinstance(value, dict) or value.get("status") != contract["jsonStatus"]:
            return None
    after = rt.inspect(doc["Id"])
    return status if snapshot(after) == snapshot(doc) and rt.process(after, gated=False) else None


def ready(rt, doc, contract):
    return bool(ready_status(rt, doc, contract))


def observe(p, rt, previous_release=None):
    validate(p)
    require("generation" in p or p["migration"]["rollbackCompatible"], "MIGRATION_ROLLBACK_BLOCKED")
    binding = p["migration"].get("flyway", {})
    defaults = {}
    artifact = package(p, image_defaults=defaults)
    old = rt.inspect(p["container"])
    public_output.begin(p, old, defaults)
    released = p.get("sameSchema") and reviewed.OWNER_LABEL in (old["Config"].get("Labels") or {})
    previous = previous_release() if (released or old["Image"] != p["oldImage"]) and previous_release else None
    if previous:
        require(old["Id"] == previous["successorCid"], "PREDECESSOR_CHANGED")
        change = predecessor_change(p, old, previous)
        require(not change, change)
    check_persistent_paths(p, old)
    baseline(p, old, predecessor_image=previous["imageId"] if previous else None)
    require(old["Image"] != p["ci"]["imageId"] or "generation" in p or "configDelta" in p or resilience.changes(p, old), "ALREADY_INSTALLED")
    require(all(rt.inspect(p[k], missing=True) is None for k in ("retainedName", "failedName")),
            "CUSTODY_NAME_OCCUPIED")
    require(ready(rt, old, p["readiness"]), "PREDECESSOR_NOT_READY")
    coordinates = MCP_CI_COORDINATES if p["ci"].get("publisherFormat") == "acquisition-mcp" else CI_COORDINATES
    create_request = reviewed.request(p, old, defaults) if reviewed.enabled(p) else request(
        old, p["ci"]["imageId"], provenance_labels(p), candidate=p.get("candidate"), image_defaults=defaults)
    if "effectiveDatasource" in binding and "generation" not in p:
        prospective = {key: create_request.get(key) for key in ("Entrypoint", "Cmd", "Env")}
        merge_image(prospective, defaults)
        flyway.datasource(binding, prospective, predecessor=False)
        if p["module"] == "ingestion":
            require("--ouf.ingestion.startup.schema-mode=VALIDATE_ONLY" not in prospective["Cmd"],
                    "CANDIDATE_VALIDATE_ONLY")
    body = {
        "operation": "module-release", "module": p["module"], "profileSha256": public_output.binding("profile", p), **public_output.run_fields(),
        "oldCid": old["Id"], "oldFrameSha256": snapshot(old), "requestSha256": public_output.binding("request", create_request),
        "oldImage": old["Image"], "ci": {k: p["ci"][k] for k in coordinates}, **artifact,
        "migrationMode": p["migration"]["mode"], "rollback": "AVAILABLE",
    }
    if previous:
        body["predecessorPlanSha256"] = previous["planSha256"]
    if p.get("sameSchema"):
        body["custody"] = {key: p[key] for key in ("retainedName", "failedName")}
    if "candidate" in p:
        removed = p["candidate"].get("removeArgs", [])
        body["candidateReview"] = {**({"commandMac": "hmac-sha256"} if public_output.run_fields() else {}),
            "predecessorCmdSha256": public_output.binding("command", old["Config"]["Cmd"]), "candidateCmdSha256": public_output.binding("command", create_request["Cmd"]),
            "removedArgs": [arg if arg in INGESTION_STARTUP_FLAGS else arg.partition("=")[0] + "=<redacted>"
                            for arg in old["Config"]["Cmd"] if arg in removed],
            "envOperations": {"SPRING_FLYWAY_ENABLED": "enable"} if p["candidate"].get("enableFlyway") else {},
        }
    if "database" in p["migration"] and "generation" not in p:
        migration = p["migration"]
        state = postgres.observe(rt, old)
        require(len(state["history"]) == migration["database"]["version"], "DATABASE_CHANGED")
        if p.get("sameSchema"):
            require([dict(version=v, checksum=c) for v, c, _ in state["history"]] == migration["installedHistory"]
                    and digest(state["schema"]) == migration["installedSchema"], "DATABASE_CHANGED")
        body.update(rollback="IF_DATABASE_UNCHANGED", databaseSha256=digest(state), schemaSha256=digest(state["schema"]),
                    migrations=migration["migrations"], migrationsSha256=digest(migration["migrations"]))
        if migration["migrations"]:
            body["targetSchemaSha256"] = migration["targetSchemaSha256"]
        if "retentionAdmin032" in migration:
            from . import retention
            reference, _ = retention.catalog(rt, old)
            body[retention.ADMIN] = retention.binding(p, reference)
    if "artifactPrefix" in p["ci"]:
        body["ci"]["artifactPrefix"] = p["ci"]["artifactPrefix"]
    if "flyway" in p["migration"] and "generation" not in p:
        jar = PurePosixPath("/app", jar_name(p["gate"]["command"]))
        require(not any(jar.is_relative_to(m["Destination"]) for m in old["Mounts"]), "FLYWAY_JAR_SHADOWED")
        body["flywayBaseline"] = flyway.baseline(flyway.observe(rt, old, predecessor=True))
    return bind_plan(p, body, old, rt, create_request, defaults)


def plan(profile: dict, runtime=None, *, previous_release=None) -> dict:
    """Read-only; no image import, lock, journal, signal or network download."""
    try:
        body, _ = observe(profile, runtime or Docker(profile), previous_release)
        return {"status": "PLANNED", "planSha256": digest(body), "plan": body}
    except Exception as exc:
        from .generation import transient
        if isinstance(profile, dict) and profile.get("sameSchema") and (
                transient(exc) or reason(exc) == "PREDECESSOR_NOT_READY"):
            return dict(status="RETRY", reason=reason(exc))
        return {"status": "HELD", "reason": reason(exc), "rollback":
                "BLOCKED" if reason(exc) == "MIGRATION_ROLLBACK_BLOCKED" else "UNVERIFIED"}


def sync_dir(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def event_fields(result):
    if "eventAt" not in result:  # Older journals.
        return {}
    stamp = result["eventAt"]
    try:
        valid = datetime.fromisoformat(stamp).astimezone(timezone.utc).isoformat() == stamp
    except (ValueError, TypeError, OverflowError):
        valid = False
    require(valid, "MODULE_RECEIPT_DRIFT")
    return {"eventAt": stamp}


def stamp_event(result):
    if result["status"] in ("READY", "ROLLED_BACK") and "eventAt" not in result:
        result["eventAt"] = datetime.now(timezone.utc).isoformat()


def receipt_identity(result):
    """Keep the original signed bytes. Only the logical binding omits the UTC audit time."""
    if not isinstance(result, dict) or "eventAt" not in result:
        return result
    require(result.get("status") in ("READY", "ROLLED_BACK"), "MODULE_RECEIPT_DRIFT")
    event_fields(result)
    return {key: value for key, value in result.items() if key != "eventAt"}


def record(root, name, data):
    # The run directory is in executor custody.
    with tempfile.NamedTemporaryFile(dir=root, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            out.close()
            tmp.unlink()
            raise
    try:
        os.link(tmp, root / name)
        sync_dir(root)
    finally:
        tmp.unlink(missing_ok=True)


def read(root, name):
    return json.loads((root / name).read_bytes())


def confirm(root, name, data):
    if (root / name).exists():
        require(read(root, name) == data, "JOURNAL_BINDING_CHANGED")
    else:
        record(root, name, data)


def unlock_module(lock):
    (lock / "owner.json").unlink(missing_ok=True)
    lock.rmdir()
    sync_dir(lock.parent)


def retained(p, rt, old):
    doc = rt.inspect(old["Id"])
    check_body(old, doc, old["Image"], old["Config"]["Image"])
    require(doc["Id"] == old["Id"] and doc["Name"] == "/" + p["retainedName"] and
            not doc["State"]["Running"] and doc["State"]["Pid"] == 0 and
            doc["State"]["StartedAt"] == old["State"]["StartedAt"] and doc["RestartCount"] == old["RestartCount"]
            and not doc["NetworkSettings"]["Networks"],
            "PREDECESSOR_NOT_RETAINED")


def park(rt, cid, name, networks, *, verify=None):
    doc = verify(rt.inspect(cid)) if verify else rt.inspect(cid)
    require(doc["Id"] == cid, "CONTAINER_ID_CHANGED")
    if doc["State"]["Running"]:
        before_effect()
        rt.stop(cid)
    doc = verify(rt.inspect(cid)) if verify else rt.inspect(cid)
    require(not doc["State"]["Running"] and doc["State"]["Pid"] == 0, "STOP_UNCONFIRMED")
    primary = doc["HostConfig"].get("NetworkMode")
    for net in sorted(doc["NetworkSettings"]["Networks"], key=lambda n: n == primary):
        require(net in networks and doc["NetworkSettings"]["Networks"][net].get("NetworkID")
                in ("", networks[net]["NetworkID"]), "UNEXPECTED_NETWORK")
        before_effect()
        rt.disconnect(cid, networks[net]["NetworkID"])
    if doc["Name"] != "/" + name:
        before_effect()
        rt.rename(cid, name)
    doc = rt.inspect(cid)
    require(doc["Name"] == "/" + name and not doc["State"]["Running"]
            and not doc["NetworkSettings"]["Networks"], "PARK_UNCONFIRMED")


def checked_generation(p, rt, old, cid, restoring=False, *, stamp=None):
    image = old["Image"] if restoring else p["ci"]["imageId"]
    config_image = old["Config"]["Image"] if restoring else image
    first = reviewed.first_inspect(rt, cid, restoring) if reviewed.enabled(p) else rt.inspect(cid)
    require(first["State"]["Running"] and first["State"]["Pid"] > 0, "GATE_NOT_RUNNING")
    generation = snapshot(first)

    defaults = None if restoring else rt.image_defaults(image)

    def checked():
        doc = rt.inspect(cid)
        require(doc["Id"] == cid and doc["Name"] == "/" + p["container"], "SERVICE_IDENTITY_CHANGED")
        check_body(*reviewed.body_args(p, old, doc, image, config_image, restoring), labels=None if restoring else reviewed.labels(p, stamp),
                   image_defaults=reviewed.defaults(p, defaults, restoring), candidate=None if restoring else p.get("candidate"))
        check_live_networks(reviewed.network_baseline(p, old, restoring), doc)
        require(snapshot(doc) == generation, "GENERATION_CHANGED")
        return doc

    checked()
    return generation, checked


def waiting_gate(p, rt, old, cid, restoring=False):
    generation, checked = checked_generation(p, rt, old, cid, restoring)
    for _ in range(p["readiness"]["attempts"]):
        if rt.process(checked(), gated=True):
            break
        rt.pause()
    else:
        raise Held("GATE_NOT_PROVEN")
    return generation, checked


def load_predecessor(p, rt, root):
    saved = json.loads((root / "baseline.private.json").read_bytes())
    if "Config" in saved:  # original full-frame journals
        return saved
    # Recover immutable fields from the retained CID; its original frame digest
    # authenticates them. DSNs and other Config.Env values never enter this journal.
    return {**rt.inspect(saved["Id"]), **saved}


def verify_database(p, rt, old, root, *, migrated=False):
    if "database" in p["migration"]:
        state = database_baseline(lambda: json.loads((root / "database.private.json").read_bytes()))
        plan = json.loads((root / "plan.json").read_bytes())
        require(digest(plan) == root.name and digest(state) == plan["databaseSha256"], "DATABASE_BASELINE_CHANGED")
        postgres.verify(rt, old, state, p["migration"], migrated=migrated)
        return plan["databaseSha256"]


def verify_flyway_return(p, rt, old, root):
    if "flyway" in p["migration"]:
        if (root / "release-signal.json").exists():
            stage = read(root, "migration-plan.json")
            require(stage["planSha256"] == root.name and stage["profileSha256"] == public_output.binding("profile", p)
                    and read(root, "migration-review-consumed.json") == {"digest": public_output.migration_binding(stage)},
                    "FLYWAY_REVIEW_CHANGED")
            flyway.verify(rt, old, stage["flywayReview"], predecessor=True)
        else:
            require(flyway.baseline(flyway.observe(rt, old, predecessor=True)) == read(root, "plan.json")["flywayBaseline"],
                    "FLYWAY_BASELINE_CHANGED")


def finish_migration(p, rt, old, cid, root, checked, expected_generation):
    migration = p["migration"]
    intent = {"cid": cid}
    if "database" in migration:
        require(expected_generation is not None, "MIGRATION_REVIEW_REQUIRED")
        retained(p, rt, old)
        intent.update(databaseSha256=read(root, "plan.json")["databaseSha256"],
                      migrationsSha256=digest(migration["migrations"]))
    success = {"cid": cid, "status": "SUCCEEDED"}
    if (root / "migration-intent.json").exists():
        require(read(root, "migration-intent.json") == intent, "MIGRATION_INTENT_CHANGED")
        if (root / "migration-complete.json").exists():
            require(read(root, "migration-complete.json") == success, "MIGRATION_FAILED")
        else:
            require("database" in migration and migration["migrations"], "MIGRATION_OUTCOME_UNCONFIRMED")
            verify_database(p, rt, old, root, migrated=True)
            record(root, "migration-complete.json", success)
        return
    verify_database(p, rt, old, root)
    require(rt.process(checked(), gated=True), "GATE_CHANGED")
    record(root, "migration-intent.json", intent)
    try:
        rt.migrate(cid, migration["command"])
    except Exception as exc:
        if isinstance(exc, Held) and str(exc) == "MIGRATION_FAILED":
            record(root, "migration-complete.json", {"cid": cid, "status": "FAILED"})
            raise
        require("database" in migration and migration["migrations"], "MIGRATION_OUTCOME_UNCONFIRMED")
        verify_database(p, rt, old, root, migrated=True)
    verify_database(p, rt, old, root, migrated=True)
    record(root, "migration-complete.json", success)


def release_checkpoint(p, rt, checked):
    """Retry the same read on the same gated CID, before or after approval."""
    try:
        return flyway.checkpoint(rt, checked())
    except Exception as exc:
        from .generation import transient
        if p.get("sameSchema") and transient(exc):
            raise SignalRetry(reason(exc)) from None
        raise


class SignalRetry(Held):
    """Keep the reviewed gate resumable when its final checks fail transiently."""


def release(p, rt, old, cid, root, restoring=False, expected_generation=None, *, database_guard=None):
    signal_file = reviewed.signal_file(p, root, restoring)
    signalled = (root / signal_file).exists()
    check = checked_generation if signalled else waiting_gate
    generation, checked = reviewed.release_gate(check, p, rt, old, cid, restoring)
    require(expected_generation is None or generation == expected_generation, "MIGRATION_GENERATION_CHANGED")
    dedicated = not restoring and p["migration"]["mode"] == "dedicated"
    if dedicated:
        require(not signalled or (root / "migration-intent.json").is_file(), "MIGRATION_OUTCOME_UNCONFIRMED")
        finish_migration(p, rt, old, cid, root, checked, expected_generation)
    if not restoring:
        retained(p, rt, old)
    if database_guard:
        database_guard()
    else:
        verify_database(p, rt, old, root, migrated=dedicated)
    signal_claim = {"cid": cid, "epoch": epoch(checked())}
    spring = not restoring and p["migration"]["mode"] == "spring-flyway"
    if signalled:
        require(read(root, signal_file) == signal_claim, "SIGNAL_GENERATION_CHANGED")
    else:
        require(rt.process(checked(), gated=True), "GATE_CHANGED")
        if spring and "flyway" in p["migration"]:
            proof = release_checkpoint(p, rt, checked)
            require(proof == read(root, "migration-plan.json")["flywayReview"], "FLYWAY_REVIEW_CHANGED")
            confirm(root, "flyway-plan.json", proof)
            require(rt.process(checked(), gated=True), "GATE_CHANGED")
        elif spring and getattr(rt, "flyway_peer", None):
            # The existing profile also permits deployments without a provable
            # Flyway reader. Preserve their normal launch; uncertainty stays HELD.
            try:
                proof = flyway.checkpoint(rt, checked())
            except Held as exc:
                if str(exc) not in ("FLYWAY_BINDING_UNPROVEN", "FLYWAY_DATASOURCE_UNPROVEN", "FLYWAY_READ_FAILED"):
                    raise
                confirm(root, "flyway-reader.json", {"reason": reason(exc)})
            else:
                confirm(root, "flyway-plan.json", proof)
            require(rt.process(checked(), gated=True), "GATE_CHANGED")
        dispatched = False

        def claim():
            nonlocal dispatched
            record(root, signal_file, signal_claim)
            dispatched = True

        try:
            if reviewed.enabled(p):
                if not restoring and p.get("configDelta", {}).get("binds"):
                    reviewed.check_binds(p, rt, checked())
                reviewed.signal(rt, checked, before_send=claim)
            else:
                claim()
                rt.signal(cid)
        except Exception as exc:
            if not dispatched:
                from .generation import transient
                if reviewed.enabled(p) and transient(exc) and not isinstance(exc, ProcessLookupError):
                    raise SignalRetry(reason(exc)) from None
                raise
            signalled = True
            record(root, signal_file + ".failure", {"reason": reason(exc)})
            # The daemon may have delivered the signal before losing the response.
    for _ in range(p["readiness"]["attempts"]):
        status = ready_status(rt, checked(), p["readiness"])
        if status:
            if spring and (signalled or (root / "flyway-plan.json").exists()):
                require((root / "flyway-plan.json").exists(), "FLYWAY_OUTCOME_UNCONFIRMED")
                try:
                    flyway.verify(rt, checked(), read(root, "flyway-plan.json"))
                except Exception as exc:
                    from .generation import transient
                    if p.get("sameSchema") and transient(exc):
                        raise SignalRetry(reason(exc)) from None
                    raise Held("FLYWAY_OUTCOME_UNCONFIRMED/" + reason(exc)) from None
            if database_guard:
                database_guard()
            else:
                verify_database(p, rt, old, root, migrated=not restoring)
            if restoring:
                verify_flyway_return(p, rt, old, root)
            live = checked()
            proof = {"successorFrameSha256": snapshot(live), "readyHttp": status}
            if p.get("sameSchema") and not restoring:
                proof["immutableFrameSha256"] = reviewed.frame.immutable(live)
                if p["module"] == "semantic":
                    proof["jarSha256"] = read(root, "flyway-plan.json")["jarSha256"]
            return proof
        rt.pause()
    if spring and (signalled or "flyway" in p["migration"]):
        raise Held("FLYWAY_OUTCOME_UNCONFIRMED")
    raise Held("PREDECESSOR_READINESS_NOT_UP" if restoring else "READINESS_NOT_UP")


def restore(p, rt, old, new, root, *, database_guard=None):
    networks = old["NetworkSettings"]["Networks"]
    cid = old["Id"]
    doc = rt.inspect(cid)
    check_body(old, doc, old["Image"], old["Config"]["Image"])
    require(doc["Id"] == cid and doc["Name"] in (old["Name"], "/" + p["retainedName"])
            and (doc["State"]["StartedAt"] == old["State"]["StartedAt"] or
                 reviewed.enabled(p) or (root / "restore-start.json").exists()), "RESTORE_IDENTITY_CHANGED")
    # A separate generation can always be isolated before checking the origin.
    if database_guard:
        database_guard()
        verify_flyway_return(p, rt, old, root)
    elif "generation" not in p:
        reviewed.verify_restore_schema(p, rt, old, root)
    attached = reviewed.attachments(p, old, doc, root) if reviewed.enabled(p) else doc["NetworkSettings"]["Networks"]
    require(set(attached) <= set(networks) and all(ep.get("NetworkID") in ("", networks[name]["NetworkID"])
            for name, ep in attached.items()), "RESTORE_NETWORK_SET_CHANGED")
    service = rt.inspect(p["container"], missing=True)
    failed = rt.inspect(p["failedName"], missing=True)
    require(service is None or service["Id"] in (cid, new), "UNKNOWN_SERVICE_OWNER")
    require(failed is None or failed["Id"] == new, "CUSTODY_NAME_OCCUPIED")
    if new:
        candidate = rt.inspect(new)
        require(candidate["Id"] == new and candidate["Image"] == p["ci"]["imageId"] and
                candidate["Name"] in (old["Name"], "/" + p["failedName"]), "RESTORE_SUCCESSOR_CHANGED")
        park(rt, new, p["failedName"], networks, verify=reviewed.parking(p, rt, old, root, new))
    owner = restore_owner(p, rt, old, root)
    require(owner is None or owner["Id"] == cid, "UNKNOWN_SERVICE_OWNER")
    if doc["State"]["Running"]:
        if (root / "restore-start.json").exists() or reviewed.enabled(p) and doc["State"]["StartedAt"] != old["State"]["StartedAt"]:
            if reviewed.enabled(p):
                return reviewed.restore_start(p, rt, old, root)
            require(read(root, "restore-start.json") == {"cid": cid} and
                    (root / "restore-generation.json").is_file() and read(root, "restore-generation.json") == {"generation": snapshot(doc)},
                    "RESTORE_GENERATION_UNCONFIRMED")
            return release(p, rt, old, cid, root, restoring=True, database_guard=database_guard)["readyHttp"]
        require(epoch(doc) == epoch(old) and snapshot(doc) == snapshot(old), "OLD_SERVICE_CHANGED")
        status = ready_status(rt, doc, p["readiness"])
        require(status, "OLD_SERVICE_CHANGED")
        return status
    if doc["Name"] != old["Name"]:
        rt.rename(cid, p["container"])
    if reviewed.enabled(p): return reviewed.reconnect_and_start(p, rt, old, root, attached)
    for name in sorted(networks, key=lambda n: n != old["HostConfig"].get("NetworkMode")):
        ep = networks[name]
        if name not in attached:
            rt.connect(cid, ep["NetworkID"], endpoint(ep))
    if (root / "restore-start.json").exists():
        require(doc["State"]["Status"] == "exited" and doc["State"]["Pid"] == 0
                and doc["State"]["StartedAt"] == old["State"]["StartedAt"]
                and doc["RestartCount"] == old["RestartCount"] and not (root / "restore-generation.json").exists(),
                "RESTORE_GENERATION_UNCONFIRMED")
    confirm(root, "restore-start.json", {"cid": cid})
    if database_guard:
        database_guard()
    rt.start(cid)
    record(root, "restore-generation.json", {"generation": snapshot(rt.inspect(cid))})
    return release(p, rt, old, cid, root, restoring=True, database_guard=database_guard)["readyHttp"]


def never_started(doc):
    state = doc["State"]
    return (state["Status"] == "created" and state.get("Running") is False and state.get("Pid") == 0
            and doc["RestartCount"] == 0 and state.get("StartedAt") == state.get("FinishedAt") == "0001-01-01T00:00:00Z")


def verify_never_started(p, rt, old, doc, root):
    require(never_started(doc)
            and not any((root / f).exists() for f in ("start-generation.json", "migration-plan.json", "release-signal.json")),
            "NEVER_STARTED_UNPROVEN")
    image = p["ci"]["imageId"]
    check_body(old, doc, image, image, created=True, labels=provenance_labels(p),
               image_defaults=rt.image_defaults(image), candidate=p.get("candidate"))
    check_created_networks(old, doc)


def start_candidate(p, rt, old, cid, root):
    reviewed.before_start(p, root, cid) if reviewed.enabled(p) else confirm(root, "start-intent.json", {"cid": cid})
    rt.start(cid)
    generation, _ = checked_generation(p, rt, old, cid)
    reviewed.started(rt, root, cid, generation) if reviewed.enabled(p) else record(root, "start-generation.json", {"cid": cid, "generation": generation})


def finish_apply(p, rt, body, old, new, root, result, defer_migration):
    start = read(root, "start-generation.json")
    require(start == reviewed.start_proof(new, rt.inspect(new), include_epoch=reviewed.enabled(p)), "START_GENERATION_CHANGED")
    review = defer_migration or "database" in p["migration"] or "flyway" in p["migration"]
    if review and p["migration"]["mode"] != "none":
        generation, checked = waiting_gate(p, rt, old, new)
        require(generation == start["generation"], "START_GENERATION_CHANGED")
        retained(p, rt, old)
        stage = {"planSha256": digest(body), "profileSha256": public_output.binding("profile", p), **public_output.run_fields(), "cid": new,
                 "generation": generation, "predecessorFrame": body["oldFrameSha256"], "migration": p["migration"]}
        if "flyway" in p["migration"] and "generation" not in p:
            proof = release_checkpoint(p, rt, checked)
            if p.get("sameSchema"):
                require(proof["pending"] == [] and proof["before"] == proof["after"], "FLYWAY_BASELINE_CHANGED")
            require(all(proof[k] == v for k, v in body["flywayBaseline"].items()), "FLYWAY_BASELINE_CHANGED")
            require(rt.process(checked(), gated=True), "GATE_CHANGED")
            stage["flywayReview"] = proof
        stage = save_stage(p, rt, old, checked, body, root, stage)
        confirm(root, "migration-plan.json", stage)
        result.update(status="GATED", migrationSha256=public_output.migration_binding(stage))
        return
    proof = release(p, rt, old, new, root, expected_generation=start["generation"])
    retained(p, rt, old)
    if p.get("sameSchema") and p["module"] == "mcp":
        proof["workerProofSha256"] = rt.release_worker(new, root.name, proof)
        verify_database(p, rt, old, root)
    result.update(status="READY", readiness="UP")
    result.update(proof)


def load_package(p, rt, body, root):
    with tempfile.TemporaryFile(dir=root) as archive:
        actual = package(p, archive)
        require(all(body[k] == v for k, v in actual.items()), "ARTIFACT_CHANGED")
        archive.seek(0)
        rt.load(archive, actual)


def execute(p, rt, body, old, root, result, defer_migration):
    result["predecessorCid"] = old["Id"]
    saved = {key: old[key] for key in ("Id", "Name", "NetworkSettings", "RestartCount")}
    saved["State"] = {key: old["State"][key] for key in ("Running", "Pid", "StartedAt")}
    confirm(root, "plan.json", body)
    reviewed.save_frame(root, saved, body) if reviewed.enabled(p) else record(root, "baseline.private.json", saved)
    if not (p.get("sameSchema") and p["module"] == "mcp"):
        load_package(p, rt, body, root)
    require(snapshot(rt.inspect(old["Id"])) == body["oldFrameSha256"], "PRE_STOP_DRIFT")
    req = candidate_request(p, rt, old, body)
    if "database" in p["migration"] and "generation" not in p:
        state = postgres.observe(rt, old)
        require(digest(state) == body["databaseSha256"], "DATABASE_CHANGED")
        publish = confirm if getattr(rt, "local_resume", False) is True else record
        publish(root, "database.private.json", state)
    verify_before_stop(p, rt, old, body, req, root)
    record(root, "stop-intent.json", {"cid": old["Id"]})
    if "generation" in p: return apply_generation(p, rt, body, old, root, result)
    try:
        switch_candidate(p, rt, old, body, req, root, result)
        new = result["successorCid"]
        finish_apply(p, rt, body, old, new, root, result, defer_migration)
    except SignalRetry:
        raise
    except Exception as exc:
        rollback(p, rt, old, root, result, exc)


def candidate_request(p, rt, old, body):
    image = p["ci"]["imageId"]
    defaults = rt.image_defaults(image) if "candidate" in p else None
    req = reviewed.request(p, old, defaults) if reviewed.enabled(p) else request(
        old, image, provenance_labels(p), candidate=p.get("candidate"), image_defaults=defaults)
    require(public_output.binding("request", req) == body["requestSha256"], "CREATE_REQUEST_CHANGED")
    return req


def switch_candidate(p, rt, old, body, req, root, result, *, continuing=False, new=None):
    image = p["ci"]["imageId"]
    networks = old["NetworkSettings"]["Networks"]
    if continuing and rt.inspect(old["Id"])["Name"] == "/" + p["retainedName"]:
        retained(p, rt, old)
    else:
        park(rt, old["Id"], p["retainedName"], networks, verify=reviewed.predecessor_guard(old) if reviewed.enabled(p) else None)
    if p.get("sameSchema") and p["module"] == "mcp":
        rt.end_admission()
    before_create(p, rt, old, body, req)
    publish = confirm if continuing else record
    publish(root, "create-intent.json", {"requestSha256": public_output.binding("request", req)})
    if new is None:
        new = rt.create(p["container"], reviewed.stamp_request(req, root) if reviewed.enabled(p) else req)
    require(matches(SHA, new) and new != old["Id"], "CREATE_ID_UNCONFIRMED")
    result["successorCid"] = new
    publish(root, "created.json", {"cid": new})
    doc = rt.inspect(new)
    if continuing and doc["State"]["Running"]:
        require(read(root, "start-intent.json") == {"cid": new}, "START_GENERATION_CHANGED")
        generation, _ = checked_generation(p, rt, old, new)
        reviewed.started(rt, root, new, generation)
        return
    require(doc["Id"] == new and doc["Name"] == old["Name"] and doc["State"]["Status"] == "created"
            and not doc["State"]["Running"], "CREATED_IDENTITY_CHANGED")
    check_body(*reviewed.body_args(p, old, doc, image, image, False), created=True, labels=reviewed.labels(p),
               image_defaults=reviewed.defaults(p, rt.image_defaults(image), False), candidate=p.get("candidate"))
    verify_created(p, rt, old, body, doc, root)
    start_candidate(p, rt, old, new, root)


def rollback(p, rt, old, root, result, exc):
    result.update(status="HELD", reason=reason(exc), rollback="HELD")
    try:
        require(not reason(exc).startswith("FLYWAY_OUTCOME_UNCONFIRMED"), "FLYWAY_OUTCOME_UNCONFIRMED")
        record(root, "rollback-intent.json", {"cid": old["Id"]})
        if ((root / "migration-intent.json").exists()
                and not (root / "migration-complete.json").exists()):
            verify_database(p, rt, old, root)
            raise Held("MIGRATION_OUTCOME_UNCONFIRMED")
        status = restore(p, rt, old, result.get("successorCid"), root)
        result.update(rollback="ROLLED_BACK", restoredCid=old["Id"], predecessorReadiness="UP",
                      predecessorReadyHttp=status)
    except Exception as rollback_exc:
        result["rollbackReason"] = reason(rollback_exc)
        if reason(rollback_exc) == "DATABASE_CHANGED":
            result["releaseReason"] = result["reason"]
            result["reason"] = "DATABASE_CHANGED"


def apply(profile: dict, plan_sha256: str, runtime=None, *, defer_migration=False, previous_release=None) -> dict:
    """Replan under exclusion; consume once, write a private receipt even on ordinary failure."""
    result = {"operation": "module-release", "status": "HELD"}
    try:
        require(matches(SHA, plan_sha256), "PLAN_DIGEST_REQUIRED")
        result["planSha256"] = plan_sha256
        validate(profile)
        if not profile["migration"]["rollbackCompatible"]:
            result["rollback"] = "BLOCKED"
            raise Held("MIGRATION_ROLLBACK_BLOCKED")
        parent = Path(profile["journal"])
        lock = parent / (profile["module"] + ".lock")
        try:
            lock.mkdir(mode=0o700)
        except FileExistsError:
            raise Held("OPERATION_IN_PROGRESS_OR_INTERRUPTED") from None
        unlock = True
        try:
            rt = runtime or Docker(profile)
            body, old = observe(profile, rt, previous_release)
            require(digest(body) == plan_sha256, "PLAN_CHANGED")
            root = parent / plan_sha256
            try:
                root.mkdir(mode=0o700)
            except FileExistsError:
                raise Held("PLAN_ALREADY_CONSUMED") from None
            sync_dir(parent)
            unlock = False
            try:
                record(lock, "owner.json", {"planSha256": plan_sha256})
                execute(profile, rt, body, old, root, result, defer_migration)
            except Exception as exc:
                result["reason"] = reason(exc)
            stamp_event(result)
            gated = result["status"] == "GATED"
            record(root, "stage.json" if gated else "receipt.json", result)
            unlock = not gated and result.get("rollback") != "HELD"
        finally:
            if unlock:
                unlock_module(lock)
    except Exception as exc:
        result.pop("eventAt", None)  # Only a published terminal receipt carries the event time.
        result.update(status="HELD", reason=reason(exc))
    return result


def migrate(profile, plan_sha256, migration_sha256, runtime=None, *, recover=False):
    """Resume the exact staged generation under the executor's installation lock."""
    validate(profile)
    require(matches(SHA, plan_sha256) and matches(SHA, migration_sha256), "MIGRATION_DIGEST_REQUIRED")
    parent = Path(profile["journal"])
    root = parent / plan_sha256
    lock = parent / (profile["module"] + ".lock")

    def read(name):
        return json.loads((root / name).read_bytes())

    stage = reviewed.forward_stage(profile, root, plan_sha256) if reviewed.enabled(profile) else read("migration-plan.json")
    staged = read("stage.json")
    require(lock.is_dir() and not (root / "receipt.json").exists() and staged["status"] == "GATED"
            and staged["migrationSha256"] == migration_sha256 == public_output.migration_binding(stage)
            and stage["planSha256"] == plan_sha256 and stage["profileSha256"] == public_output.binding("profile", profile),
            "MIGRATION_PLAN_CHANGED")
    rt = runtime or Docker(profile)
    old = load_predecessor(profile, rt, root)
    cid = stage["cid"]
    require(cid == staged["successorCid"] and snapshot(old) == stage["predecessorFrame"], "STAGED_FRAME_CHANGED")
    retained(profile, rt, old)
    check = checked_generation if (root / "release-signal.json").exists() else waiting_gate
    generation, _ = check(profile, rt, old, cid)
    require(generation == stage["generation"], "MIGRATION_GENERATION_CHANGED")
    publish = confirm if recover else record
    publish(root, "migration-review-consumed.json", {"digest": migration_sha256})
    result = {**staged, "status": "HELD"}
    try:
        proof = release(profile, rt, old, cid, root, expected_generation=generation)
        retained(profile, rt, old)
        result.update(status="READY", readiness="UP")
        result.update(proof)
    except SignalRetry as exc:
        return dict(result, status="RETRY", reason=reason(exc))
    except Exception as exc:
        rollback(profile, rt, old, root, result, exc)
    if ("flyway" in profile["migration"] and result.get("rollback") == "HELD"
            and not (root / "rollback-intent.json").exists()):
        # An uncertain signal may finish while no executor is running. Retain
        # the reviewed stage for a fresh dispatch to reconcile it read-only.
        return result
    stamp_event(result)
    reviewed.publish_result(rt, root, result) if reviewed.enabled(profile) else record(root, "receipt.json", result)
    if result.get("rollback") != "HELD":
        reviewed.unlock(lock, plan_sha256) if reviewed.enabled(profile) else unlock_module(lock)
    return result


from .contract import validate_profile_options

_plan = plan
_apply = apply
_rollback = rollback


def plan(profile: dict, runtime=None, *, previous_release=None) -> dict:
    try:
        validate_profile_options(profile)
    except Held as exc:
        return {"status": "HELD", "reason": reason(exc), "rollback": "UNVERIFIED"}
    return _plan(profile, runtime, previous_release=previous_release)


def apply(profile: dict, plan_sha256: str, runtime=None, *, defer_migration=False, previous_release=None) -> dict:
    try:
        validate_profile_options(profile)
    except Held as exc:
        return {"operation": "module-release", "status": "HELD", "reason": reason(exc)}
    if reviewed.enabled(profile):
        return apply_reviewed(profile, plan_sha256, runtime, previous_release, defer_migration)
    return _apply(profile, plan_sha256, runtime, defer_migration=defer_migration, previous_release=previous_release)


def rollback(p, rt, old, root, result, exc):
    validate_profile_options(p)
    if reviewed.enabled(p):
        return reviewed.rollback(p, rt, old, root, result, exc)
    return _rollback(p, rt, old, root, result, exc)


def database_baseline(read_snapshot):
    try:
        return read_snapshot()
    except FileNotFoundError:
        raise Held("DATABASE_BASELINE_MISSING") from None


plan = public_output.release_output(plan)
apply = public_output.release_output(apply)
_migrate = migrate
observe = public_output.release_output(observe)


def matches_predecessor(profile, doc, previous):
    return not predecessor_change(profile, doc, previous)


def predecessor_change(profile, doc, previous):
    """None for the released container, or the reason it is not recognized."""
    # The signed predecessor frame belongs to the run that issued its receipt.
    with public_output.scope(dict(profile)):
        public_output.use_plan(previous)
        if snapshot(doc, recorded=True) == previous["successorFrameSha256"]:
            return None
        stamp = previous["planSha256"]
        if (not profile.get("sameSchema") or previous.get("immutableFrameSha256") != reviewed.frame.immutable(doc)
                or doc["Config"]["Labels"].get(reviewed.OWNER_LABEL) != stamp):
            return "PREDECESSOR_CHANGED"
        if previous.get("restart") != dict(cid=doc["Id"], planSha256=stamp,
                                           startedAt=doc["State"]["StartedAt"], pid=doc["State"]["Pid"]):
            # The same container, started by someone who left no receipt of this start.
            return "PREDECESSOR_START_UNPROVEN"
        return None


def bind_plan(p, body, old, rt, request, defaults):
    if "generation" in p:
        from .generation import plan_binding
        body["generation"] = plan_binding(p, rt, old, request, defaults)
    return reviewed.bind_plan(p, body, old) if reviewed.enabled(p) else (body, old)


def verify_before_stop(p, rt, old, body, req, root):
    if "generation" in p:
        from .generation import verify_empty
        verify_empty(p, rt, old, body, dict(old, Config=req))
    else:
        verify_flyway_return(p, rt, old, root)


def apply_generation(p, rt, body, old, root, result):
    from .generation import apply_candidate
    apply_candidate(p, rt, body, old, root, result)


def save_stage(p, rt, old, checked, body, root, stage):
    if "generation" in p:
        from .generation import review
        stage["migration"] = review(p, rt, old, checked(), body)
        require(rt.process(checked(), gated=True), "GATE_CHANGED")
    return stage


def apply_reviewed(profile, stamp, runtime, previous, defer):
    if "generation" in profile:
        from .generation import run
        return run(profile, stamp, runtime, previous=previous)
    return reviewed.apply(profile, stamp, runtime, previous, defer)


@public_output.release_output
def migrate(profile, plan_sha256, migration_sha256, runtime=None, *, recover=False):
    if "generation" in profile:
        from .generation import run
        require(matches(SHA, migration_sha256), "MIGRATION_DIGEST_REQUIRED")
        return run(profile, plan_sha256, runtime, approval=migration_sha256)
    return _migrate(profile, plan_sha256, migration_sha256, runtime, recover=recover)


def before_create(p, rt, old, body, req):
    retained(p, rt, old)
    if "generation" in p:
        from .generation import verify_empty
        verify_empty(p, rt, old, body, dict(old, Config=req))


def verify_created(p, rt, old, body, doc, root):
    reviewed.created(p, old, doc, root)
    if "generation" in p:
        from .generation import verify_empty
        verify_empty(p, rt, old, body, dict(old, Config=doc["Config"]))


def reconcile(root, step, intent, observe, perform, *, proof=None, restart=False, attempts=1, pause=None,
              dispatch=None):
    """Under the installation lock, observe returns a verified proof or None for absence.

    Never infer absence from an exception. Only the exact intent may adopt an
    effect. Re-observe after dispatch, including a lost reply or a name conflict.
    A confirmed identity cannot be replaced. Only liveness can be restarted.
    """
    claim = step + "-intent.json"
    proof = proof or step + ".json"
    # Only a versioned intent can prove that no dispatch was possible.
    # Legacy journals and an interrupted dispatch both have an unknown outcome.
    if not (root / claim).exists():
        require(perform is not None, "CREATE_UNCERTAIN")
        require(not dispatch or not (root / dispatch).exists(), "DISPATCH_WITHOUT_INTENT")
        phase = "new"
    else:
        confirm(root, claim, intent)
        if dispatch and not (root / dispatch).exists():
            phase = "prepared"
        else:
            if dispatch:
                confirm(root, dispatch, intent)
            phase = "dispatched"

    def observed():
        # A late Engine reply may be visible only on a subsequent inspect.
        # Wait on the same identity, without repeating the dispatch.
        for attempt in range(attempts):
            if attempt:
                pause()
            current = observe()
            if current is not None:
                return current
        return None

    current = observed() if phase == "dispatched" else observe()
    if phase == "new":
        require(current is None and not (root / proof).exists(), step.upper() + "_WITHOUT_INTENT")
        before_effect()
        record(root, claim, intent)
    elif phase == "prepared":
        require(current is None, "INSTALL_OWNER_CHANGED")
        if perform is None:
            absent = {"cid": None, "status": "NOT_DISPATCHED"}
            confirm(root, proof, absent)
            return absent
    elif perform is None:
        # Return is observation-only. An absent name is not proof of cancellation.
        require(current is not None, "CREATE_UNCERTAIN")
    if current is None:
        require(restart or not (root / proof).exists(), step.upper() + "_CONFIRMED_EFFECT_MISSING")
        before_effect()
        if dispatch:
            confirm(root, dispatch, intent)
        try:
            perform()
        except (OSError, Held):
            current = observed()
            if current is None:
                raise
        else:
            current = observed()
        require(current is not None, step.upper() + "_UNCONFIRMED")
    confirm(root, proof, current)
    return current


def restore_owner(p, rt, old, root):
    if "generation" in p:
        reviewed.verify_restore_schema(p, rt, old, root)
    return rt.inspect(p["container"], missing=True)


def named_effect(rt, name, label, value, reason):
    """Absence by name alone does not rule out a renamed creation."""
    doc = rt.inspect(name, missing=True)
    owned = rt.owned_containers(label, value)
    if doc is None and owned:
        doc = rt.inspect(name, missing=True)  # CREATE may have just completed
    require(not owned if doc is None else owned == {doc["Id"]}, reason)
    return doc


def journal_history(directory, prefix, marker, next_stamp):
    """Follow at most the distinct journal entries present at the first hit."""
    stamp = next_stamp()
    entry = directory / (prefix + stamp)
    if not (entry / marker).exists():
        return
    remaining = set(directory.iterdir())
    for _ in range(len(remaining)):
        require(entry in remaining and (entry / marker).is_file(), "JOURNAL_HISTORY_CHANGED")
        remaining.remove(entry)
        yield stamp
        stamp = next_stamp()
        entry = directory / (prefix + stamp)
        if not (entry / marker).exists():
            return
    raise Held("JOURNAL_HISTORY_CHANGED")
