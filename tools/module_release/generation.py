"""New database on the predecessor's PostgreSQL instance. Caller owns the installation lock."""
from pathlib import Path

from . import flyway, operation as op, postgres, public_output, reviewed
from .contract import SHA, digest, matches, require
from .frame import merge_image, snapshot


def project(p, old):
    env = p["generation"]["environment"]
    values = old["Config"]["Env"]
    names = [e.partition("=")[0] for e in values]
    require(len(names) == len(set(names)) and env.keys() <= set(names), "INVALID_GENERATION_ENV")
    updated = [name + "=" + env[name] if name in env else value for name, value in zip(names, values)]
    return dict(old, Config=dict(old["Config"], Env=updated))


def origin(p, rt, old):
    migration = p["migration"]
    if "flyway" in migration:
        state = flyway.observe(rt, old, predecessor=True)
        db = migration["flyway"]
        url, role = flyway.datasource(db, old["Config"], predecessor=True)
        name, oid = db["database"], state["db"]
    else:
        db = migration["database"]
        state = postgres.observe(rt, old)
        require(len(state["history"]) == db["version"] > 0, "DATABASE_CHANGED")
        url, role, name = postgres.database_target(db, old, rt.inspect(db["postgresCid"]), batch_return=True)
        oid = state["databaseOid"]
    connection = {"observer": p["generation"]["observer"], "role": role, "database": name}
    facts = postgres.generation_facts(rt, db, connection, url.port or 5432, source=True)
    require(facts["databaseOid"] == oid and matches(r"[1-9][0-9]*", facts["roleOid"]), "ORIGIN_CHANGED")
    return {"postgresCid": db["postgresCid"], "system": facts["system"], "database": name,
            "databaseOid": oid, "roleOid": facts["roleOid"], "stateSha256": digest(state)}


def verify_origin(p, rt, old, plan):
    current = origin(p, rt, old) if old is not None else None
    require(current == plan["generation"]["origin"], "ORIGIN_CHANGED")


def destination(p, rt, old, candidate, source, *, empty):
    g = p["generation"]
    migration = p["migration"]
    if "flyway" in migration:
        db = migration["flyway"]
        if old is not None:
            before, previous_role = flyway.datasource(db, old["Config"], predecessor=True)
        else:
            pg = rt.inspect(db["postgresCid"])
        after, role = flyway.datasource(dict(db, database=g["database"]), candidate["Config"], predecessor=False)
        require("--ouf.ingestion.startup.schema-mode=VALIDATE_ONLY" not in candidate["Config"]["Cmd"],
                "CANDIDATE_VALIDATE_ONLY")
    else:
        db = migration["database"]
        pg = rt.inspect(db["postgresCid"])
        if old is not None:
            before, previous_role, _ = postgres.database_target(db, old, pg, batch_return=True)
        after, role, name = postgres.database_target(db, candidate, pg, batch_return=True)
        require(name == g["database"], "DATABASE_BINDING_CHANGED")
    require(role == g["role"], "DATABASE_BINDING_CHANGED")
    if old is None:
        nets = {ep["NetworkID"] for ep in candidate["NetworkSettings"]["Networks"].values()}
        require(pg["Id"] == db["postgresCid"] and pg["State"]["Running"] and any(
            ep["NetworkID"] in nets and after.hostname in
            [pg["Name"].lstrip("/"), ep["IPAddress"], *(ep.get("Aliases") or [])]
            for ep in pg["NetworkSettings"]["Networks"].values()), "DATABASE_HOST_CHANGED")
    else:
        require(before.hostname == after.hostname and (before.port or 5432) == (after.port or 5432)
                and previous_role != role, "DATABASE_BINDING_CHANGED")
    facts = postgres.generation_facts(rt, db, g, after.port or 5432)
    if source is not None:
        require(facts["system"] == source["system"] and facts["roleOid"] != source["roleOid"],
                "DATABASE_BINDING_CHANGED")
        require(facts["databaseOid"] != source["databaseOid"] and g["database"] != source["database"],
                "SAME_DATABASE")
    require(facts["exclusive"] is True and facts["foreignSessions"] is False
            and (not empty or facts["idle"] is True), "DATABASE_IN_USE")
    require(not empty or facts["empty"] is True, "DATABASE_NOT_EMPTY")
    keys = ("system", "databaseOid", "roleOid")
    require(all(matches(r"[1-9][0-9]*", facts[k]) for k in keys), "DATABASE_IDENTITY_REQUIRED")
    return {"postgresCid": db["postgresCid"], "database": g["database"], "role": role,
            **{k: facts[k] for k in keys}}


def plan_binding(p, rt, old, request, defaults, *, networks=None, started=False):
    source = origin(p, rt, old) if old is not None else None
    config = {k: request.get(k) for k in ("Cmd", "Env", "Entrypoint")}
    merge_image(config, defaults)
    settings = old["NetworkSettings"] if old is not None else {"Networks": networks}
    candidate = {"Config": config, "NetworkSettings": settings}
    target = destination(p, rt, old, candidate, source, empty=not started)
    pair = {"mode": "new", "origin": source, "destination": target, "migrationMode": p["migration"]["mode"]}
    if "database" in p["migration"]:
        pair["migrationsSha256"] = digest(p["migration"]["migrations"])
        pair["targetSchemaSha256"] = p["migration"]["targetSchemaSha256"]
    return pair


def verify_empty(p, rt, old, plan, candidate):
    verify_origin(p, rt, old, plan)
    pair = plan["generation"]
    target = destination(p, rt, old, candidate, pair["origin"], empty=True)
    require(target == pair["destination"], "DESTINATION_CHANGED")


def review(p, rt, old, candidate, plan):
    migration = p["migration"]
    if "flyway" in migration:
        rows = flyway.reviewed_inventory(candidate, migration["flyway"])
    else:
        rows = migration["migrations"]
    require(rows, "MIGRATION_INVENTORY_REQUIRED")
    verify_empty(p, rt, old, plan, candidate)
    return {"mode": migration["mode"], "count": len(rows), "historySha256": digest(rows)}


def verify_final(p, rt, old, candidate, plan, proof):
    verify_origin(p, rt, old, plan)
    pair = plan["generation"]
    target = destination(p, rt, old, candidate, pair["origin"], empty=False)
    require(target == pair["destination"], "DESTINATION_CHANGED")
    migration = p["migration"]
    if "flyway" in migration:
        db = dict(migration["flyway"], database=target["database"])
        current = flyway.observe(rt, candidate, binding=db)
        rows = current["history"]
        # Flyway can record creation of the configured schema before the first SQL migration.
        if rows and rows[0]["type"] == "SCHEMA":
            marker = rows[0]
            require(marker["checksum"] is None and marker["version"] in (None, "0")
                    and marker["script"] in (db["schema"], '"' + db["schema"] + '"'), "FLYWAY_HISTORY_UNPROVEN")
            rows = rows[1:]
        require(current["db"] == target["databaseOid"] and current["peer"] == target["postgresCid"]
                and digest(rows) == proof["historySha256"], "FLYWAY_HISTORY_UNPROVEN")
    else:
        baseline = {"history": [], "schema": [], "databaseOid": target["databaseOid"]}
        postgres.verify(rt, candidate, baseline, migration, migrated=True)


# Immutable journal entries are the state machine. An intent precedes each
# external effect. A return always supersedes any earlier forward state.
STATES = (
    ("return-receipt.json", "ROLLED_BACK"),
    ("return-intent.json", "RETURNING"),
    ("rollback-intent.json", "RETURNING"),
    ("migration-failure.json", "RETURNING"),
    ("receipt.json", "FINISHED"),
    ("release-signal.json", "SIGNALLING"),
    ("migration-complete.json", "MIGRATED"),
    ("migration-intent.json", "MIGRATING"),
    ("migration-review-consumed.json", "APPROVED"),
    ("stage.json", "GATED"),
    ("start-intent.json", "STARTING"),
    ("create-intent.json", "CREATING"),
    ("stop-intent.json", "PARKING"),
)


def state(root):
    return next((value for name, value in STATES if (root / name).is_file()), "PREPARING")


def launch(p, rt, root, plan, old, stage, receipt, phase):
    cid = stage["cid"]
    op.retained(p, rt, old)
    expected = stage["generation"]
    generation, checked = reviewed.release_gate(op.checked_generation, p, rt, old, cid, False)
    require(expected == generation, "MIGRATION_GENERATION_CHANGED")
    proof = stage["migration"]
    if phase in ("GATED", "APPROVED"):
        require(rt.process(checked(), gated=True), "GATE_CHANGED")
        require(review(p, rt, old, checked(), plan) == proof, "MIGRATION_INVENTORY_CHANGED")
        if proof["mode"] == "dedicated":
            op.record(root, "migration-intent.json", {"cid": cid})
            rt.migrate(cid, p["migration"]["command"])
    if proof["mode"] == "dedicated":
        # After an interrupted exec, only a complete history can authorize serve.
        verify_final(p, rt, old, checked(), plan, proof)
        op.confirm(root, "migration-complete.json", {"cid": cid, "status": "SUCCEEDED"})
    claim = {"cid": cid, "epoch": op.epoch(checked())}
    if phase == "SIGNALLING":
        require(op.read(root, "release-signal.json") == claim, "SIGNAL_GENERATION_CHANGED")
    else:
        require(rt.process(checked(), gated=True), "GATE_CHANGED")
        op.record(root, "release-signal.json", claim)
        reviewed.signal(rt, checked)
    for _ in range(p["readiness"]["attempts"]):
        status = op.ready_status(rt, checked(), p["readiness"])
        if status:
            verify_final(p, rt, old, checked(), plan, proof)
            op.retained(p, rt, old)
            return dict(receipt, status="READY", readiness="UP", readyHttp=status,
                        successorFrameSha256=snapshot(checked()))
        rt.pause()
    raise op.Held("READINESS_NOT_UP")


def finish_return(p, stamp, rt, root):
    restored = reviewed.return_run(p, stamp, rt)
    failure = reviewed.optional(root, "migration-failure.json")
    if failure is None:
        return restored
    result = dict(restored, operation="module-release", status="HELD", reason=failure["reason"],
                  rollback=restored["status"])
    if restored["status"] == "HELD":
        result["rollbackReason"] = restored["reason"]
    return result


def staged(root, plan, approval):
    stage = op.read(root, "migration-plan.json")
    gated = op.read(root, "stage.json")
    require(stage["planSha256"] == gated["planSha256"] == root.name and stage["cid"] == gated["successorCid"]
            and stage["profileSha256"] == plan["profileSha256"] and gated["status"] == "GATED"
            and gated["migrationSha256"] == public_output.migration_binding(stage)
            and (approval is None or approval == gated["migrationSha256"]), "MIGRATION_PLAN_CHANGED")
    return stage, gated


def confirm_ready(p, rt, root, plan, old, stage, receipt):
    reviewed.return_state(p, rt, old, root, plan, receipt)
    op.retained(p, rt, old)
    candidate = rt.inspect(stage["cid"])
    require(snapshot(candidate) == stage["generation"] and op.ready(rt, candidate, p["readiness"]),
            "TERMINAL_READINESS_CHANGED")
    verify_final(p, rt, old, candidate, plan, stage["migration"])
    lock = reviewed.lock_path(p)
    if lock.exists():
        reviewed.unlock(lock, root.name)
    else:
        reviewed.cleanup(lock, root.name)
    return receipt


def run(p, stamp, runtime, *, approval=None, previous=None):
    result = {"operation": "module-release", "status": "HELD"}
    try:
        op.validate(p)
        require(matches(SHA, stamp), "PLAN_DIGEST_REQUIRED")
        result["planSha256"] = stamp
        lock = reviewed.lock_path(p)
        root = lock.parent / stamp
        rt = runtime or op.Docker(p)
        if not lock.exists() and not root.exists():
            require(approval is None, "MIGRATION_PLAN_CHANGED")
            return reviewed.apply(p, stamp, rt, previous, True)
        if lock.exists():
            reviewed.owner(lock, stamp)
        plan = op.read(root if (root / "plan.json").exists() else lock, "plan.json")
        require(digest(plan) == stamp and plan["profileSha256"] == public_output.profile_binding(p, plan),
                "PLAN_CHANGED")
        phase = state(root)
        if phase in ("RETURNING", "ROLLED_BACK"):
            if approval is not None:
                staged(root, plan, approval)
            return finish_return(p, stamp, rt, root)
        if phase != "FINISHED":
            reviewed.owner(lock, stamp)
        if phase in ("PREPARING", "PARKING", "CREATING", "STARTING"):
            require(approval is None, "MIGRATION_PLAN_CHANGED")
            return reviewed.return_run(p, stamp, rt)
        if phase == "FINISHED":
            receipt = op.read(root, "receipt.json")
            if receipt["status"] != "READY":
                return reviewed.return_run(p, stamp, rt)
        old = op.load_predecessor(p, rt, root)
        require(old["Id"] == plan["oldCid"] and snapshot(old) == plan["oldFrameSha256"], "RETURN_BASELINE_CHANGED")
        stage, gated = staged(root, plan, approval)
        if phase == "FINISHED":
            return confirm_ready(p, rt, root, plan, old, stage, receipt)
        if approval is None:
            require(phase == "GATED", "MIGRATION_REVIEW_REQUIRED")
            candidate = rt.inspect(stage["cid"])
            require(rt.process(candidate, gated=True), "GATE_CHANGED")
            verify_empty(p, rt, old, plan, candidate)
            return reviewed.resume(p, rt, stamp)
        op.confirm(root, "migration-review-consumed.json", {"digest": approval})
        try:
            receipt = launch(p, rt, root, plan, old, stage, gated, phase)
        except Exception as exc:
            op.confirm(root, "migration-failure.json", {"reason": op.reason(exc)})
            return finish_return(p, stamp, rt, root)
        reviewed.publish_result(rt, root, receipt)
        reviewed.unlock(lock, stamp)
        return receipt
    except Exception as exc:
        return dict(result, reason=op.reason(exc))
