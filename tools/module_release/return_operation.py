"""Reviewed return to the retained predecessor of a READY or interrupted release."""
import json
from pathlib import Path
import time

from . import postgres
from .contract import SHA, digest, matches, require
from .frame import snapshot, verify_terminal
from .recovery import verify_stop_claim
from .operation import (Docker, checked_generation, database_baseline, load_predecessor, read as journal_read, reason,
                        record, restore, retained, unlock_module, verify_flyway_return, verify_never_started)

# Image ID qualified in the MCP D-080 predecessor-return workflow.
MCP_123_IMAGE = "sha256:c6ef9f9e168653d37165a1472209050733af123180315489fd7f700e08c4e2ad"
BATCH_RETURN_WAIT_SECONDS = 300


def is_batch_return(profile):
    migration = profile["migration"]
    return (profile["module"] == "mcp" and profile["ci"].get("pullRequest") == 135
            and migration["mode"] == "dedicated" and migration.get("database", {}).get("version") == 22
            and [item["version"] for item in migration["migrations"]] == list(range(23, 28)))


def batch_return_guard(profile, rt, old, cid, root, plan, receipt):
    migration = profile["migration"]
    require(plan["oldImage"] == old["Image"] == MCP_123_IMAGE, "MCP_123_PREDECESSOR_REQUIRED")
    require(migration["rollbackCompatible"] is True and migration["database"]["urlEnv"] == "MCP_DATABASE_URL"
            and profile["readiness"]["acceptStatus"] == [204]
            and plan["migrations"] == migration["migrations"]
            and plan["targetSchemaSha256"] == migration["targetSchemaSha256"], "MCP_BATCH_RETURN_PLAN_CHANGED")
    stage = journal_read(root, "migration-plan.json")
    migration_stamp = migration_binding(stage)
    require(stage["migration"] == migration and stage["cid"] == cid and stage["planSha256"] == root.name
            and stage["profileSha256"] == plan["profileSha256"]
            and stage["predecessorFrame"] == plan["oldFrameSha256"]
            and receipt["migrationSha256"] == migration_stamp
            and journal_read(root, "migration-review-consumed.json") == {"digest": migration_stamp}
            and journal_read(root, "migration-complete.json") == {"cid": cid, "status": "SUCCEEDED"},
            "MCP_BATCH_MIGRATION_UNPROVEN")
    baseline = database_baseline(lambda: journal_read(root, "database.private.json"))
    require(digest(baseline) == plan["databaseSha256"], "RETURN_BASELINE_CHANGED")
    def observe():
        value = rt.database(old, batch_return=True)
        postgres.verify_state(postgres.observed_state(value), baseline, migration, migrated=True)
        status = value["batchReturn"]
        require(status["primary"] is True, "MCP_BATCH_WRITER_UNPROVEN")
        require(status["admissionsClosed"] is True, "MCP_BATCH_ADMISSIONS_OPEN")
        return status

    def check(*, wait=False):
        deadline = time.monotonic() + (BATCH_RETURN_WAIT_SECONDS if wait else 0)
        while True:
            status = observe()
            if status["drained"] is True and status["writerFenced"] is True:
                return
            if time.monotonic() >= deadline:
                require(status["drained"] is True, "MCP_BATCH_QUEUE_NOT_DRAINED")
                require(False, "MCP_BATCH_WRITER_FENCE_MISSING")
            rt.pause()

    return check


def interrupted_successor(profile, rt, old, plan, root):
    """Identify the owned candidate before starting a reviewed return from an open release."""
    if not (root / "created.json").exists():
        require(not (root / "create-intent.json").exists(), "CREATE_OWNERSHIP_UNCONFIRMED")
        return None
    cid = journal_read(root, "created.json")["cid"]
    require(matches(SHA, cid) and cid != old["Id"] and journal_read(root, "create-intent.json") ==
            {"requestSha256": plan["requestSha256"]}, "RECOVERY_CREATE_CHANGED")
    retained(profile, rt, old)
    new = rt.inspect(profile["container"])
    require(new["Id"] == cid, "IMMEDIATE_SUCCESSOR_CHANGED")
    if new["State"]["Status"] == "created":
        verify_never_started(profile, rt, old, new, root)
    else:
        generation, _ = checked_generation(profile, rt, old, cid)
        require(journal_read(root, "start-generation.json") == {"cid": cid, "generation": generation},
                "START_GENERATION_UNCONFIRMED")
    return cid


def run(profile, stamp, runtime=None, *, recover=False, seal=None):
    require(matches(SHA, stamp) and {"database", "flyway"}.intersection(profile["migration"]),
            "INVALID_RETURN_PLAN")
    parent = Path(profile["journal"])
    root = parent / stamp
    lock = parent / (profile["module"] + ".lock")

    def read(name):
        return json.loads((root / name).read_bytes())
    result = return_start(profile, root, stamp)
    if "reason" in result:
        return result
    try:
        resuming, interrupted = claim_return_lock(lock)
    except FileExistsError:
        resuming, interrupted, owned = return_recovery(profile, root, lock, stamp, recover)
        terminal = root / "return-receipt.json"
        if owned and resuming and terminal.is_file():
            # Re-attest the existing receipt and finish the interrupted commit.
            return finish_completed_return(profile, runtime, root, lock, seal)
        if terminal.exists() or not (owned and (resuming or interrupted)):
            return dict(result, reason="OPERATION_IN_PROGRESS_OR_INTERRUPTED")
    unlock = not (resuming or interrupted)
    try:
        plan = read("plan.json")
        require(digest(plan) == stamp and plan["profileSha256"] == profile_binding(profile, plan), "RETURN_PLAN_CHANGED")
        rt = runtime or Docker(profile)
        old = load_predecessor(profile, rt, root)
        require(snapshot(old, recorded=True) == plan["oldFrameSha256"] and old["Id"] == plan["oldCid"], "RETURN_BASELINE_CHANGED")
        if interrupted:
            verify_stop_claim(rt, old, plan, root)
            if resuming:
                require(not (root / "create-intent.json").exists() or (root / "created.json").is_file(),
                        "CREATE_OWNERSHIP_UNCONFIRMED")
                cid = read("created.json")["cid"] if (root / "created.json").exists() else None
                if cid and rt.inspect(cid)["State"]["Running"]:
                    require(read("start-generation.json") == {"cid": cid, "generation": snapshot(rt.inspect(cid))},
                            "START_GENERATION_CHANGED")
            else:
                cid = interrupted_successor(profile, rt, old, plan, root)
        else:
            receipt = read("receipt.json")
            require(receipt["status"] == "READY" and receipt["planSha256"] == stamp
                    and receipt["predecessorCid"] == old["Id"]
                    and (resuming or not (root / "return-intent.json").exists()), "RETURN_ALREADY_CONSUMED_OR_UNAVAILABLE")
            cid = receipt["successorCid"]
        if "database" in profile["migration"]:
            require(digest(database_baseline(lambda: read("database.private.json"))) == plan["databaseSha256"], "RETURN_BASELINE_CHANGED")
        claim = {"cid": cid, "planSha256": stamp}
        verify_flyway_return(profile, rt, old, root)
        batch_guard = None
        if not interrupted and is_batch_return(profile):
            batch_guard = batch_return_guard(profile, rt, old, cid, root, plan, receipt)
        if resuming:
            require(read("return-intent.json") == claim, "RETURN_INTENT_CHANGED")
            new = rt.inspect(cid) if cid else None
            if new and new["State"]["Running"] and not interrupted:
                require(snapshot(new, recorded=True) == receipt["successorFrameSha256"], "IMMEDIATE_SUCCESSOR_CHANGED")
        else:
            if not interrupted:
                retained(profile, rt, old)
                new = rt.inspect(profile["container"])
                require(new["Id"] == cid and snapshot(new, recorded=True) == receipt["successorFrameSha256"],
                        "IMMEDIATE_SUCCESSOR_CHANGED")
                if batch_guard:
                    batch_guard(wait=True)
                    retained(profile, rt, old)
                    new = rt.inspect(profile["container"])
                    require(new["Id"] == cid and snapshot(new, recorded=True) == receipt["successorFrameSha256"],
                            "IMMEDIATE_SUCCESSOR_CHANGED")
                unlock = False
                record(lock, "owner.json", {"planSha256": stamp})
            record(root, "return-intent.json", claim)
        try:
            status = restore(profile, rt, old, cid, root, database_guard=batch_guard)
            result.update(status="ROLLED_BACK", restoredCid=old["Id"], predecessorReadiness="UP", predecessorReadyHttp=status)
            if batch_guard:
                result.update(predecessorImageId=old["Image"], targetSchemaSha256=plan["targetSchemaSha256"],
                              batchAdmissionsClosed=True, batchQueueDrained=True, batchWriterFenced=True)
        except Exception as exc:
            result["reason"] = reason(exc)
        if result["status"] == "ROLLED_BACK":
            close_receipt(profile, root, "return-receipt", result, seal, old)
        unlock = result["status"] == "ROLLED_BACK"
    except Exception as exc:
        hold_return(result, exc)
    finally:
        if unlock:
            unlock_module(lock)
    return result


from .contract import validate_profile_options

_run = run


def run(profile, stamp, runtime=None, *, recover=False, seal=None):
    validate_profile_options(profile)
    from . import reviewed
    if reviewed.enabled(profile):
        return reviewed.return_run(profile, stamp, runtime)
    return _run(profile, stamp, runtime, recover=recover, seal=seal)


from .public_output import migration_binding, profile_binding, release_output
run = release_output(run)


from .operation import close_receipt, read_file, ready, verify_database


def completed_return(profile, rt, root):
    """Verify the immutable receipt, its journals and the restored service without effects."""
    receipt = journal_read(root, "return-receipt.json")
    plan = journal_read(root, "plan.json")
    require(plan["profileSha256"] == profile_binding(profile, plan), "RETURN_PLAN_CHANGED")
    old = load_predecessor(profile, rt, root)
    require(snapshot(old, recorded=True) == plan["oldFrameSha256"], "RETURN_BASELINE_CHANGED")
    verify_terminal(root, "return-receipt", receipt, profile["module"], profile["container"], read_file, predecessor=old, profile=profile)
    successor = journal_read(root, "created.json")["cid"] if (root / "created.json").is_file() else None
    doc = rt.inspect(profile["container"])
    require(doc["Id"] == receipt["restoredCid"] == plan["oldCid"] and doc["State"]["Running"]
            and ready(rt, doc, profile["readiness"]), "RETURN_READINESS_CHANGED")
    if (root / "restore-start.json").is_file():
        require(journal_read(root, "restore-generation.json") == {"generation": snapshot(doc)},
                "TERMINAL_GENERATION_CHANGED")
    else:
        require(snapshot(doc, recorded=True) == plan["oldFrameSha256"], "TERMINAL_GENERATION_CHANGED")
    failed = rt.inspect(profile["failedName"], missing=True)
    if successor:
        require(failed and failed["Id"] == successor and not failed["State"]["Running"] and
                not failed["NetworkSettings"]["Networks"], "PARK_UNCONFIRMED")
    else:
        require(failed is None, "CUSTODY_NAME_OCCUPIED")
    if is_batch_return(profile):
        forward = journal_read(root, "receipt.json")
        batch_return_guard(profile, rt, old, successor, root, plan, forward)()
    else:
        verify_database(profile, rt, old, root)
    verify_flyway_return(profile, rt, old, root)
    return receipt, old


def return_ready(profile, root):
    if profile["module"] != "onboarding":
        return True
    try:
        receipt = journal_read(root, "receipt.json")
    except (OSError, ValueError):
        return False
    return isinstance(receipt, dict) and receipt.get("status") == "READY"


def return_recovery(profile, root, lock, stamp, recover):
    owned = recover and (lock / "owner.json").is_file() and journal_read(lock, "owner.json") == {"planSha256": stamp}
    resuming = (root / "return-intent.json").is_file()
    interrupted = (profile["module"] != "onboarding" and "flyway" in profile["migration"]
                   and not (root / "receipt.json").exists())
    return resuming, interrupted, owned


def finish_completed_return(profile, runtime, root, lock, seal):
    receipt, old = completed_return(profile, runtime or Docker(profile), root)
    close_receipt(profile, root, "return-receipt", receipt, seal, old)
    unlock_module(lock)
    return receipt


def hold_return(result, exc):
    if result["status"] == "ROLLED_BACK":
        raise exc
    result["reason"] = reason(exc)


def claim_return_lock(lock):
    lock.mkdir(mode=0o700)
    return False, False


def return_start(profile, root, stamp):
    result = {"planSha256": stamp, "status": "HELD"}
    if not return_ready(profile, root):
        result["reason"] = "RETURN_READY_REQUIRED"
    return result
