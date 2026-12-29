"""New database on a dedicated PostgreSQL instance. Caller owns the installation lock."""
import json
import os
import tempfile
from pathlib import Path
import subprocess
from urllib.parse import unquote, urlsplit

from . import bootstrap, contract, instance, flyway, operation as op, postgres, public_output, reviewed
from .contract import SHA, digest, matches, require
from .frame import merge_image, snapshot


FILE_MODULES = ("ingestion", "onboarding", "udp")
PASSWORD_TARGETS = tuple("/database/spring."+name+".password" for name in
                         ("datasource", "datasource.hikari", "flyway"))


def file_source(p):
    if p.get("module") not in FILE_MODULES or "install" not in p:
        return None
    mounts = [row for row in p["install"].get("binds", []) if row["target"].startswith("/database/")]
    if not mounts and not p["migration"]["flyway"].get("passwordFiles"):
        return None
    source = Path(p["journal"]).parent / (p["module"]+"-db")
    require(len(mounts) == len(PASSWORD_TARGETS) and {row["target"] for row in mounts} == set(PASSWORD_TARGETS)
            and all(row["mode"] == "ro" and Path(row["source"]) == source for row in mounts),
            "DATABASE_FILES_REQUIRED")
    return source


def bootstrap_password(p):
    return instance.password(Path(p["journal"]) / ("bootstrap-" + p["generation"]["bootstrapSha256"]))


def environment(p, inherited=()):
    if p.get("module") == "mcp" and "install" in p:
        from .reprocessing import check_permit
        check_permit(p)
    secret = bootstrap_password(p)
    check_database_file(p, secret)
    return project_environment(p, secret, inherited)


def check_database_file(p, secret):
    source = file_source(p)
    if source:
        import stat
        info = source.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
                and info.st_gid == int(p["install"]["user"].split(":")[0])
                and stat.S_IMODE(info.st_mode) == 0o440 and source.read_bytes() == secret.encode("ascii"),
                "DATABASE_FILE_CUSTODY")


def project_environment(p, secret, inherited=()):
    g = p["generation"]
    env = g["environment"].copy()
    db = p["migration"].get("flyway") or p["migration"]["database"]
    key = db["urlEnv"]
    if "sslmode=verify-full" not in env[key].split("?", 1)[-1].split("&"):
        env[key] += ("&" if "?" in env[key] else "?") + "sslmode=verify-full"
    if "flyway" in p["migration"]:
        if not file_source(p):
            env[db["passwordEnv"]] = secret
        raw = dict(item.split("=", 1) for item in inherited if "=" in item).get("SPRING_APPLICATION_JSON", "{}")
        obj, _ = flyway.check_application_json(raw, db)
        require(isinstance(obj.setdefault("spring", {}), dict), "COMPETING_DATABASE_CONFIG")
        obj["spring"].update(flyway.spring_properties(db, env))
        env["SPRING_APPLICATION_JSON"] = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    else:
        url = urlsplit(env[key])
        require(url.username == g["role"] and url.password is None and url.netloc.count("@") == 1,
                "INVALID_GENERATION_ENV")
        env[key] = env[key].replace("@", ":" + secret + "@", 1)
    return env


def project(p, old):
    values = old["Config"]["Env"]
    env = environment(p, values)
    names = [e.partition("=")[0] for e in values]
    require(len(names) == len(set(names)) and env.keys() - {"SPRING_APPLICATION_JSON"} <= set(names),
            "INVALID_GENERATION_ENV")
    if "SPRING_APPLICATION_JSON" in env and "SPRING_APPLICATION_JSON" not in names:
        values = [*values, "SPRING_APPLICATION_JSON="]
        names.append("SPRING_APPLICATION_JSON")
    updated = [name + "=" + env[name] if name in env else value for name, value in zip(names, values)]
    return dict(old, Config=dict(old["Config"], Env=updated))


class Retry(op.Held):
    """Observation budget exhausted. Preserve the journal and the gate."""


def transient(exc):
    return isinstance(exc, (Retry, OSError, subprocess.TimeoutExpired)) or (
        isinstance(exc, op.Held) and str(exc) in {
            "FLYWAY_READ_FAILED", "DATABASE_READ_FAILED", "ENGINE_REQUEST_FAILED", "MIGRATION_TIMEOUT"
        })


def database_read(p, rt, read, *args, **kwargs):
    # Retry only read-only observations, never a migration, DDL or a signal.
    for attempt in range(p["readiness"]["attempts"]):
        try:
            return read(*args, **kwargs)
        except (op.Held, OSError, subprocess.TimeoutExpired) as exc:
            if not transient(exc):
                raise
            if attempt + 1 == p["readiness"]["attempts"]:
                raise Retry("DATABASE_CONNECTION_UNAVAILABLE") from None
            rt.pause()


def origin(p, rt, old):
    migration = p["migration"]
    if "flyway" in migration:
        state = database_read(p, rt, flyway.observe, rt, old, predecessor=True)
        db = migration["flyway"]
        url, role = flyway.datasource(db, old["Config"], predecessor=True)
        name, oid = db["database"], state["db"]
    else:
        db = migration["database"]
        state = database_read(p, rt, postgres.observe, rt, old)
        require(len(state["history"]) == db["version"] > 0, "DATABASE_CHANGED")
        url, role, name = postgres.database_target(db, old, rt.inspect(db["postgresCid"]), batch_return=True)
        oid = state["databaseOid"]
    connection = {"observer": p["generation"]["observer"], "role": role, "database": name}
    facts = database_read(p, rt, postgres.generation_facts, rt, db, connection, url.port or 5432, source=True)
    require(facts["databaseOid"] == oid and matches(r"[1-9][0-9]*", facts["roleOid"]), "ORIGIN_CHANGED")
    return {"postgresCid": db["postgresCid"], "system": facts["system"], "database": name,
            "databaseOid": oid, "roleOid": facts["roleOid"], "stateSha256": digest(state)}


def verify_origin(p, rt, old, plan):
    current = origin(p, rt, old) if old is not None else None
    require(current == plan["generation"]["origin"], "ORIGIN_CHANGED")


def approved_target(p, source):
    g = p["generation"]
    stamp = g["bootstrapSha256"]
    root = Path(p["journal"]) / ("bootstrap-" + stamp)
    require((root / "receipt.json").is_file(), "BOOTSTRAP_RECEIPT_REQUIRED")
    receipt = op.read(root, "receipt.json")
    body = op.read(root, "plan.json")
    require(digest(body) == stamp and body["operation"] == "module-database-bootstrap"
            and receipt == dict(body, status="CREATED", planSha256=stamp,
                                roleOid=receipt["roleOid"], databaseOid=receipt["databaseOid"])
            and body["module"] == p["module"] and body["database"] == g["database"]
            and body["role"] == g["role"] and body["source"] == (source and source["database"])
            and body["ip"] in {net["ipv4"] for net in p["networks"].values()}, "BOOTSTRAP_RECEIPT_MISMATCH")
    peer = instance.approved(dict(instanceSha256=body["instanceSha256"], journal=p["journal"]))
    require(peer["dockerSocket"] == p["dockerSocket"] and peer["postgresCid"] == body["postgresCid"]
            and all(peer[k] == body[k] for k in ("system", "sourceSystem", "networkId")), "INSTANCE_RECEIPT_MISMATCH")
    if g.get("previousWritablePaths") == []:
        require(peer["sourceCid"] is None and peer["sourceSystem"] is None
                and peer["initialImage"] == peer["image"], "WRITABLE_INVENTORY_REQUIRED")
    if source:
        require(source["system"] != peer["system"], "SAME_POSTGRES_INSTANCE")
        require(source["postgresCid"] == peer["sourceCid"] and source["system"] == peer["sourceSystem"],
                "ORIGIN_CHANGED")
    if p["module"] == "mcp":
        require(body["admin032Sha256"] is None, "INVALID_ADMIN_032")
        if atomic_mcp(p):
            require(p["ci"].get("sourceBranch") != contract.MCP_T2_SOURCE_BRANCH, "MCP_INVENTORY_CHANGED")
    return receipt


def application_config(p, config, old=None):
    env = environment(p, old["Config"]["Env"] if old else ())
    check_application_config(p, config, env, old)


def check_application_config(p, config, env, old=None):
    entries = [item.partition("=") for item in config["Env"]]
    values = {key: value for key, _, value in entries}
    require(len(entries) == len(values) and env.items() <= values.items(), "INVALID_GENERATION_ENV")
    if old is not None:
        previous = dict(item.split("=", 1) for item in old["Config"]["Env"] if "=" in item)
        db = p["migration"].get("flyway") or p["migration"]["database"]
        url = previous[db["urlEnv"]]
        password = previous.get(db.get("passwordEnv")) or urlsplit(url).password or ""
        fields = [*values.values(), *(config.get("Cmd") or []), *(config.get("Entrypoint") or [])]
        require(not any(token and token in value for token in (url, password, unquote(password)) for value in fields),
                "OLD_DATABASE_CREDENTIALS")
    if p["module"] == "mcp":
        selectors = ("MCP_DATABASE", "MCP_DB_", "DATABASE_URL", "PGHOST", "PGUSER", "PGDATABASE",
                     "PGSERVICE", "PGOPTIONS", "PGPORT", "PGPASSWORD", "PGPASSFILE", "MCP_CONFIG")
        require(not any(k not in env and k.upper().startswith(selectors) for k in values)
                and config["Cmd"] == ["/usr/local/bin/ouf-mcp", "server"],
                "COMPETING_DATABASE_CONFIG")
    else:
        db = p["migration"]["flyway"]
        prefix = db["urlEnv"][:-3]
        protected = ("springdatasource", "springconfig", "springprofiles", "springmain",
                     "springapplicationjson", "springautoconfigure", "springjndi")
        require(not any(k not in env and (k.startswith(prefix) or flyway.canonical_property(k).startswith(protected))
                        for k in values), "COMPETING_DATABASE_CONFIG")


def target_binding(p, receipt):
    m = p["migration"]
    return dict(m.get("flyway") or m["database"], database=receipt["database"],
                postgresCid=receipt["postgresCid"], socket="/var/run/postgresql", effectiveDatasource="profile-env",
                generationPeer=True)


def extension_inventory(module):
    initial = {"postgis": "public"} if module == "udp" else {}
    expected = {"udp": {**initial, "pgcrypto": "ouf_udp"},
                "semantic": {"pg_trgm": "public", "pgcrypto": "public"}}.get(module, initial)
    return initial, expected


def check_extensions(module, actual, *, empty, final):
    initial, expected = extension_inventory(module)
    require(isinstance(actual, dict) and initial.items() <= actual.items() <= expected.items()
            and (not empty or actual == initial), "ADMIN_PREPARATION_CHANGED")
    require(not final or actual == expected, "ADMIN_PREPARATION_CHANGED")


def destination(p, rt, old, candidate, source, *, empty, probe=False, final=False):
    g = p["generation"]
    application_config(p, candidate["Config"], old)
    receipt = approved_target(p, source)
    db = target_binding(p, receipt)
    pg = rt.inspect(db["postgresCid"])
    if "flyway" in p["migration"]:
        after, role = flyway.datasource(db, candidate["Config"], predecessor=False)
        require("--ouf.ingestion.startup.schema-mode=VALIDATE_ONLY" not in candidate["Config"]["Cmd"],
                "CANDIDATE_VALIDATE_ONLY")
    else:
        after, role, name = postgres.database_target(db, candidate, pg, batch_return=True)
        require(name == g["database"] and after.query == "sslmode=verify-full", "DATABASE_BINDING_CHANGED")
    require(role == g["role"] and (after.port or 5432) == 5432, "DATABASE_BINDING_CHANGED")
    nets = {ep["NetworkID"] for ep in candidate["NetworkSettings"]["Networks"].values()}
    require(pg["Id"] == db["postgresCid"] and pg["State"]["Running"] and any(
        ep["NetworkID"] == receipt["networkId"] and ep["NetworkID"] in nets and after.hostname in
        [pg["Name"].lstrip("/"), ep["IPAddress"], *(ep.get("Aliases") or [])]
        for ep in pg["NetworkSettings"]["Networks"].values()), "DATABASE_HOST_CHANGED")
    if old is not None:
        previous = dict(item.split("=", 1) for item in old["Config"]["Env"] if "=" in item)
        before = urlsplit(previous[db["urlEnv"]].removeprefix("jdbc:"))
        require(before.hostname != after.hostname and (before.username or previous.get(db.get("userEnv"))) != role,
                "DATABASE_BINDING_CHANGED")
    facts = database_read(p, rt, postgres.generation_facts, rt, db, dict(g, observer="postgres"), 5432)
    require(facts["system"] != receipt["sourceSystem"], "SAME_POSTGRES_INSTANCE")
    require(facts["exclusive"] is True, "DATABASE_IN_USE")
    require(not empty or facts["empty"] is True, "DATABASE_NOT_EMPTY")
    keys = ("system", "databaseOid", "roleOid")
    require(all(matches(r"[1-9][0-9]*", facts[k]) for k in keys), "DATABASE_IDENTITY_REQUIRED")
    require(all(facts[k] == receipt[k] for k in keys)
            and facts["marker"] == "module-bootstrap/" + g["bootstrapSha256"], "BOOTSTRAP_RECEIPT_MISMATCH")
    check_extensions(p["module"], facts["extensions"], empty=empty, final=False)
    if final:
        # The authenticated bootstrap inventory is readable even when the
        # migration history relation has not been created. Poll this evidence
        # before querying a missing relation as if the connection had failed.
        if facts["empty"] and "flyway" in p["migration"]:
            raise Retry("MIGRATION_NOT_STARTED")
        require(facts["empty"] is False, "DATABASE_CHANGED")
    if probe:
        networks = {ep["NetworkID"] for ep in candidate["NetworkSettings"]["Networks"].values()
                    if ep["IPAddress"] == receipt["ip"]}
        addresses = [ep["IPAddress"] for ep in pg["NetworkSettings"]["Networks"].values()
                     if ep["NetworkID"] in networks]
        require(len(addresses) == 1 and addresses[0], "DATABASE_HOST_CHANGED")
        identity = database_read(p, rt, postgres.application_identity, p, candidate, after, addresses[0])
        require(identity == {k: receipt[k] for k in ("database", "role", "databaseOid", "roleOid", "ip")}
                | {"marker": facts["marker"]}, "APPLICATION_CONNECTION_UNPROVEN")
    return {"postgresCid": db["postgresCid"], "database": g["database"], "role": role,
            "bootstrapReceiptSha256": digest(receipt),
            **({"extensions": facts["extensions"]} if final else {}),
            **{k: facts[k] for k in keys}}


def atomic_mcp(p):
    migration = p["migration"]
    return p["module"] == "mcp" and ("sqlDirectory" in migration or len(migration["migrations"]) >= 4)


def plan_binding(p, rt, old, request, defaults, *, networks=None, started=False):
    if atomic_mcp(p) and not started:
        bootstrap.mcp_scripts(p["migration"])
    if old is not None:
        shared = sorted(m.get("Source") or m["Destination"] for m in old["Mounts"] if m.get("RW") is not False)
        require(not shared, "SEPARATE_WRITABLE_PATHS " + ", ".join(shared))
    options = request["HostConfig"].get("LogConfig", {}).get("Config") or {}
    private = set(environment(p))
    # Docker uses Go regex syntax. Do not approximate it with Python re.
    require(not options.get("env-regex") and private.isdisjoint(options.get("env", "").split(",")),
            "REMOVE_PRIVATE_LOG_EXPORT")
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


def verify_empty(p, rt, old, plan, candidate, *, probe=False):
    verify_origin(p, rt, old, plan)
    pair = plan["generation"]
    target = destination(p, rt, old, candidate, pair["origin"], empty=True, probe=probe)
    require(target == pair["destination"], "DESTINATION_CHANGED")


def backup_empty(p, root, plan):
    """Preserve the exact freshly bootstrapped database, including extensions, before any DDL."""
    target = plan["generation"]["destination"]
    path = root / "before-migration.dump"
    receipt = "before-migration.json"
    if not (root / receipt).exists():
        require(not (root / "install-migration.json").exists(), "MIGRATION_BACKUP_REQUIRED")
        command = ["/usr/bin/docker", "--host", "unix://" + p["dockerSocket"], "exec", "-i", "-u",
                   "postgres", target["postgresCid"]]
        with tempfile.NamedTemporaryFile(dir=root, delete=False, buffering=0) as out:
            tmp = Path(out.name)
            try:
                op.before_effect()
                result = subprocess.run(command + ["pg_dump", "-w", "-Fc", "-h", "/var/run/postgresql",
                                        "--role=" + target["role"], "-d", target["database"]],
                                        stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL, timeout=120)
                out.flush()
                os.fsync(out.fileno())
                out.seek(0)
                require(not result.returncode and out.read(5) == b"PGDMP", "MIGRATION_BACKUP_FAILED")
                out.seek(0)
                check = subprocess.run(command + ["pg_restore", "--file=/dev/null"], stdin=out,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
                require(not check.returncode, "MIGRATION_BACKUP_INVALID")
                out.seek(0)
                pin = contract.checksum(out)
                out.close()
                op.before_effect()
                os.replace(tmp, path)
                op.sync_dir(root)
                op.record(root, receipt, dict(planSha256=digest(plan), destination=target, sha256=pin))
            finally:
                out.close()
                tmp.unlink(missing_ok=True)
    verify_backup(root, plan)


def verify_backup(root, plan):
    target = plan["generation"]["destination"]
    receipt = "before-migration.json"
    path = root / "before-migration.dump"
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1, "MIGRATION_BACKUP_REQUIRED")
    with path.open("rb") as stream:
        require(op.read(root, receipt) == dict(planSha256=digest(plan), destination=target,
                                               sha256=contract.checksum(stream)), "MIGRATION_BACKUP_DRIFT")


def review(p, rt, old, candidate, plan):
    migration = p["migration"]
    if "flyway" in migration:
        rows = flyway.reviewed_inventory(candidate, migration["flyway"])
    else:
        rows = migration["migrations"]
    require(rows, "MIGRATION_INVENTORY_REQUIRED")
    verify_empty(p, rt, old, plan, candidate, probe=True)
    return {"mode": migration["mode"], "count": len(rows), "historySha256": digest(rows)}


def verify_final(p, rt, old, candidate, plan, proof):
    pair = plan["generation"]
    target = destination(p, rt, old, candidate, pair["origin"], empty=False, final=True)
    extensions = target.pop("extensions")
    require(target == pair["destination"], "DESTINATION_CHANGED")
    migration = p["migration"]
    if "flyway" in migration:
        db = target_binding(p, target)
        current = database_read(p, rt, flyway.observe, rt, candidate, binding=db, observer="postgres")
        rows = current["history"]
        # Flyway can record creation of the configured schema before the first SQL migration.
        if rows and rows[0]["type"] == "SCHEMA":
            marker = rows[0]
            require(marker["checksum"] is None and marker["version"] in (None, "0")
                    and marker["script"] in (db["schema"], '"' + db["schema"] + '"'), "FLYWAY_HISTORY_UNPROVEN")
            rows = rows[1:]
        require(current["db"] == target["databaseOid"] and current["peer"] == target["postgresCid"],
                "FLYWAY_HISTORY_UNPROVEN")
        # A committed prefix may precede the extension DDL. Only the complete
        # reviewed history can authorize serving, including after a retry.
        if len(rows) < proof.get("count", 0):
            expected = flyway.reviewed_inventory(candidate, db)
            require(digest(expected) == proof["historySha256"] and rows == expected[:len(rows)],
                    "FLYWAY_HISTORY_UNPROVEN")
            raise Retry("MIGRATION_HISTORY_PENDING")
        require(digest(rows) == proof["historySha256"], "FLYWAY_HISTORY_UNPROVEN")
        check_extensions(p["module"], extensions, empty=False, final=True)
    else:
        rt.candidate_cid = candidate["Id"]
        baseline = {"history": [], "schema": [], "databaseOid": target["databaseOid"]}
        current = postgres.observed_state(database_read(p, rt, rt.database, candidate, binding=target_binding(p, target)))
        postgres.verify_state(current, baseline, migration, migrated=True)
    verify_origin(p, rt, old, plan)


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


def dispatch_once(action, *args):
    # The durable intent already exists. On a lost reply, fall through to
    # observation just like a fresh executor finding that intent.
    try:
        action(*args)
    except (OSError, subprocess.TimeoutExpired, op.Held) as exc:
        if not transient(exc):
            raise
        return False
    return True


def signal_state(root, name, claim):
    """Old journals have only the dispatch marker. Never infer non-delivery from them."""
    dispatch = root / (name + ".json")
    sent = root / (name + "-sent.json")
    if dispatch.exists():
        reviewed.check_present(root, name + "-prepared.json", claim, "SIGNAL_GENERATION_CHANGED")
        require(op.read(root, dispatch.name) == claim, "SIGNAL_GENERATION_CHANGED")
        if sent.exists():
            require(op.read(root, sent.name) == claim, "SIGNAL_GENERATION_CHANGED")
            return "SENT"
        # A pidfd pins a task, not its handler. Between observing an armed
        # shell and a second send it can exec or reset USR1 (supervised gate).
        return "UNKNOWN"
    require(not sent.exists(), "SIGNAL_GENERATION_CHANGED")
    op.confirm(root, name + "-prepared.json", claim)
    return "UNSENT"


def send_signal(root, name, claim, send, *args):
    # No fallible observation between this immutable marker and the effect.
    op.record(root, name + ".json", claim)
    if dispatch_once(send, *args):
        op.record(root, name + "-sent.json", claim)


def verify_ready(p, rt, old, candidate, plan, proof):
    try:
        return verify_final(p, rt, old, candidate, plan, proof)
    except Retry as exc:
        # Flyway finishes before the application becomes available. A short
        # history is pending only until then, afterwards it is unproven.
        if str(exc) in ("MIGRATION_NOT_STARTED", "MIGRATION_HISTORY_PENDING"):
            raise op.Held("FLYWAY_HISTORY_UNPROVEN") from None
        raise


def migration_outcome(p, rt, old, checked, plan, proof):
    for attempt in range(p["readiness"]["attempts"]):
        try:
            return verify_ready(p, rt, old, checked(), plan, proof)
        except op.Held as exc:
            # An exec may still be committing. A stable mismatch at the
            # deadline permits isolation, never replay or serving.
            if (str(exc) not in ("DATABASE_CHANGED", "FLYWAY_HISTORY_UNPROVEN")
                    or attempt + 1 == p["readiness"]["attempts"]):
                raise
            rt.pause()


def complete_dedicated(p, rt, old, checked, plan, proof, *, pending=True):
    if pending and atomic_mcp(p):
        pair = plan["generation"]
        verify_origin(p, rt, old, plan)
        try:
            target = destination(p, rt, old, checked(), pair["origin"], empty=True, probe=True)
        except op.Held as exc:
            if str(exc) != "DATABASE_NOT_EMPTY":
                raise
            # A committed transaction must pass the full history and schema check below.
        else:
            require(target == pair["destination"] and rt.process(checked(), gated=True), "GATE_CHANGED")
            require(proof == {"mode": "dedicated", "count": len(p["migration"]["migrations"]),
                              "historySha256": digest(p["migration"]["migrations"])}, "MIGRATION_PLAN_CHANGED")
            if not bootstrap.migrate_empty(p, target):
                raise Retry("MCP_MIGRATION_UNVERIFIED")
    migration_outcome(p, rt, old, checked, plan, proof)


def available(p, rt, checked):
    ready = p["readiness"]
    status = op.ready_status(rt, checked(), ready)
    if status and ready["functionsPath"] is not None:
        if not op.ready_status(rt, checked(), ready, path=ready["functionsPath"]):
            return None
    return status


def confirm_available(p, rt, checked):
    for attempt in range(p["readiness"]["attempts"]):
        if attempt:
            rt.pause()
        if available(p, rt, checked):
            return
    raise Retry("READINESS_NOT_UP")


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
            if not atomic_mcp(p):
                dispatch_once(rt.migrate, cid, p["migration"]["command"])
    if proof["mode"] == "dedicated":
        # After an interrupted exec, only a complete history can authorize serve.
        require(op.read(root, "migration-intent.json") == {"cid": cid}, "MIGRATION_PLAN_CHANGED")
        complete_dedicated(p, rt, old, checked, plan, proof, pending=phase not in ("MIGRATED", "SIGNALLING"))
        op.confirm(root, "migration-complete.json", {"cid": cid, "status": "SUCCEEDED"})
    claim = {"cid": cid, "epoch": op.epoch(checked())}
    if signal_state(root, "release-signal", claim) == "UNSENT":
        require(rt.process(checked(), gated=True), "GATE_CHANGED")
        try:
            with reviewed.prepared_signal(rt, checked) as dispatch:
                send_signal(root, "release-signal", claim, *dispatch)
        except ProcessLookupError:
            raise op.Held("GATE_NOT_RUNNING") from None
    for _ in range(p["readiness"]["attempts"]):
        status = available(p, rt, checked)
        if status:
            # Admission of this exact generation also resolves a lost reply.
            op.confirm(root, "release-signal-sent.json", claim)
            migration_outcome(p, rt, old, checked, plan, proof)
            op.retained(p, rt, old)
            return dict(receipt, status="READY", readiness="UP", readyHttp=status,
                        successorFrameSha256=snapshot(checked()))
        rt.pause()
    if not rt.process(checked(), gated=True):
        raise Retry("READINESS_NOT_UP")
    raise op.Held("READINESS_NOT_UP")


def finish_return(p, stamp, rt, root, *, explicit=False, **publication):
    restored = reviewed.restore_release(p, stamp, rt, **publication)
    if explicit or restored["status"] == "RETRY":
        return restored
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
    cid = reviewed.return_state(p, rt, old, root, plan, receipt)
    require(stage["cid"] == cid and receipt["predecessorCid"] == old["Id"]
            and receipt["planSha256"] == root.name and receipt.get("configDeltaSha256") == plan.get("configDeltaSha256")
            and receipt["successorFrameSha256"] == stage["generation"], "RECOVERY_RECEIPT_CHANGED")
    op.retained(p, rt, old)
    candidate = rt.inspect(stage["cid"])
    require(snapshot(candidate) == stage["generation"], "MIGRATION_GENERATION_CHANGED")
    confirm_available(p, rt, lambda: candidate)
    verify_ready(p, rt, old, candidate, plan, stage["migration"])
    if "receiptSigning" in p and (root / "receipt.ed25519").exists():
        import module_receipt
        module_receipt.attest(p["receiptSigning"], root)
    return publish_ready(p, rt, root, receipt)


def publish_ready(p, rt, root, receipt):
    # A2 still has to persist its result, pointer and optional signature.
    if not getattr(rt, "defer_ready_unlock", False):
        release_ready(p, root)
    return receipt


def release_ready(p, root):
    # READY is immutable. A leftover lock is reconciled independently.
    lock = reviewed.lock_path(p)
    try:
        if lock.exists():
            reviewed.unlock(lock, root.name)
        else:
            reviewed.cleanup(lock, root.name)
    except OSError as exc:
        # Never replace READY with an I/O diagnostic. The next run checks
        # ownership and retries cleanup. This sidecar is best effort only.
        if not (root / "unlock-failure.json").exists():
            try:
                op.record(root, "unlock-failure.json", {"reason": op.reason(exc)})
            except OSError:
                pass


def forward(p, rt, root, plan, phase, previous, observed):
    result = dict(operation="module-release", status="HELD", planSha256=root.name, predecessorCid=plan["oldCid"])
    if "configDeltaSha256" in plan:
        result.update(reviewed.dossier.receipt(plan))
    if phase == "PREPARING":
        # No stop intent yet. Recheck the entire live plan, including custody.
        current, old = observed or op.observe(p, rt, previous)
        require(current == plan, "PLAN_CHANGED")
        root.mkdir(mode=0o700, exist_ok=True)
        op.sync_dir(root.parent)
        op.execute(p, rt, plan, old, root, result, True)
    else:
        old = op.load_predecessor(p, rt, root)
        require(old["Id"] == plan["oldCid"] and snapshot(old) == plan["oldFrameSha256"], "RETURN_BASELINE_CHANGED")
        apply_candidate(p, rt, plan, old, root, result)
    reviewed.publish_result(rt, root, result)
    if result.get("rollback") == "ROLLED_BACK":
        reviewed.unlock(reviewed.lock_path(p), root.name)
    return result


def apply_candidate(p, rt, plan, old, root, result):
    image = p["ci"]["imageId"]
    defaults = rt.image_defaults(image)
    req = reviewed.request(p, old, defaults)
    require(public_output.binding("request", req) == plan["requestSha256"], "CREATE_REQUEST_CHANGED")
    require(op.read(root, "stop-intent.json") == {"cid": old["Id"]}, "STOP_CLAIM_CHANGED")
    networks = old["NetworkSettings"]["Networks"]
    retained = rt.inspect(p["retainedName"], missing=True)
    if retained is None:
        verify_empty(p, rt, old, plan, dict(old, Config=req))
        op.park(rt, old["Id"], p["retainedName"], networks, verify=reviewed.predecessor_guard(old))
    op.before_create(p, rt, old, plan, req)
    op.confirm(root, "retained.json", {"cid": old["Id"]})

    def created():
        doc = op.named_effect(rt, p["container"], reviewed.OWNER_LABEL, root.name, "CREATE_OWNER_CHANGED")
        if doc is None:
            return None
        cid = doc["Id"]
        require(matches(SHA, cid) and cid != old["Id"] and doc["Name"] == old["Name"]
                and (doc["Config"].get("Labels") or {}).get(reviewed.OWNER_LABEL) == root.name,
                "CREATE_OWNER_CHANGED")
        reviewed.park_guard(p, rt, old, root, cid)(doc)
        if op.never_started(doc):
            op.check_created_networks(reviewed.projected(p, old), doc)
        else:
            require(reviewed.optional(root, "start-intent.json") == {"cid": cid}, "START_UNPROVEN")
        return {"cid": cid}

    def create():
        rt.create(p["container"], reviewed.stamp_request(req, root))

    cid = op.reconcile(root, "create", {"requestSha256": plan["requestSha256"]}, created, create,
                       proof="created.json", attempts=p["readiness"]["attempts"], pause=rt.pause)["cid"]
    result["successorCid"] = cid
    if op.never_started(rt.inspect(cid)):
        op.verify_created(p, rt, old, plan, rt.inspect(cid), root)
    require(op.read(root, "create-proof.json")["cid"] == cid, "CREATE_ID_UNCONFIRMED")

    def started():
        doc = rt.inspect(cid)
        if op.never_started(doc):
            return None
        _, checked = op.checked_generation(p, rt, old, cid)
        doc = checked()
        reviewed.candidate_generation(root, cid, doc)
        return reviewed.start_proof(cid, doc, include_epoch=True)

    def start():
        reviewed.before_start(p, root, cid)
        rt.start(cid)

    op.reconcile(root, "start", {"cid": cid}, started, start, proof="start-generation.json",
                 attempts=p["readiness"]["attempts"], pause=rt.pause)
    try:
        op.finish_apply(p, rt, plan, old, cid, root, result, True)
    except Exception as exc:
        if transient(exc):
            raise
        reviewed.rollback(p, rt, old, root, result, exc)


def transition(root, rt, *, returning):
    """Select direction from durable facts before dispatching any effect."""
    phase = state(root)
    if returning or phase in ("RETURNING", "ROLLED_BACK"):
        return "RETURNING"
    if phase not in ("PREPARING", "FINISHED") and (root / "start-intent.json").exists():
        cid = op.read(root, "created.json")["cid"]
        require(matches(SHA, cid) and op.read(root, "start-intent.json") == {"cid": cid},
                "START_GENERATION_CHANGED")
        if rt.inspect(cid)["State"]["Status"] == "exited":
            # return_state and park_guard authenticate the stopped frame
            # even if no live process was ever observed.
            return "RETURNING"
    return phase


def run(p, stamp, runtime, *, approval=None, previous=None, returning=False, **publication):
    result = {"operation": "module-release", "status": "HELD"}
    try:
        op.validate(p)
        require(matches(SHA, stamp), "PLAN_DIGEST_REQUIRED")
        result["planSha256"] = stamp
        lock = reviewed.lock_path(p)
        root = lock.parent / stamp
        rt = runtime or op.Docker(p)
        observed = None
        if not returning and not lock.exists() and not root.exists():
            require(approval is None, "MIGRATION_PLAN_CHANGED")
            observed = op.observe(p, rt, previous)
            require(digest(observed[0]) == stamp, "PLAN_CHANGED")
            reviewed.acquire(lock, stamp, observed[0])
        if lock.exists():
            reviewed.owner(lock, stamp)
        phase = transition(root, rt, returning=returning)
        if phase == "RETURNING":
            if approval is not None:
                staged(root, op.read(root, "plan.json"), approval)
            return finish_return(p, stamp, rt, root, explicit=returning, **publication)
        plan = op.read(root if (root / "plan.json").exists() else lock, "plan.json")
        require(digest(plan) == stamp and plan["profileSha256"] == public_output.profile_binding(p, plan),
                "PLAN_CHANGED")
        if phase != "FINISHED":
            reviewed.owner(lock, stamp)
        if phase in ("PREPARING", "PARKING", "CREATING", "STARTING"):
            require(approval is None, "MIGRATION_PLAN_CHANGED")
            return forward(p, rt, root, plan, phase, previous, observed)
        if phase == "FINISHED":
            receipt = op.read(root, "receipt.json")
            if receipt["status"] != "READY":
                return reviewed.restore_release(p, stamp, rt)
        old = op.load_predecessor(p, rt, root)
        require(old["Id"] == plan["oldCid"] and snapshot(old) == plan["oldFrameSha256"], "RETURN_BASELINE_CHANGED")
        stage, gated = staged(root, plan, approval)
        rt.candidate_cid = stage["cid"]
        expected = {"digest": gated["migrationSha256"]}
        consumed = reviewed.optional(root, "migration-review-consumed.json")
        if phase != "GATED":
            require(consumed == expected, "MIGRATION_REVIEW_UNPROVEN")
        if approval is None and hasattr(rt, "migration_owner"):
            # A2 validates the original claim even if dispatch died before
            # copying its digest into the module journal.
            issuer = rt.migration_owner(gated)
            require(issuer or consumed is None, "MIGRATION_REVIEW_UNPROVEN")
            if issuer:
                rt.release_run = issuer
                approval = expected["digest"]
        if phase == "FINISHED":
            require(receipt.get("migrationSha256") == expected["digest"]
                    and (not hasattr(rt, "migration_owner") or receipt.get("releaseRun") == rt.release_run),
                    "RECOVERY_RECEIPT_CHANGED")
            return confirm_ready(p, rt, root, plan, old, stage, receipt)
        if consumed is None and approval is None:
            cid = reviewed.return_state(p, rt, old, root, plan)
            require(cid == stage["cid"], "MIGRATION_GENERATION_CHANGED")
            candidate = rt.inspect(cid)
            require(snapshot(candidate) == stage["generation"] and rt.process(candidate, gated=True), "GATE_CHANGED")
            verify_empty(p, rt, old, plan, candidate)
            return gated
        if consumed is None:
            op.record(root, "migration-review-consumed.json", expected)
        try:
            receipt = launch(p, rt, root, plan, old, stage, gated, phase)
        except op.Held as exc:
            if transient(exc):
                raise
            op.confirm(root, "migration-failure.json", {"reason": op.reason(exc)})
            return finish_return(p, stamp, rt, root)
        reviewed.publish_result(rt, root, receipt)
        return publish_ready(p, rt, root, receipt)
    except Exception as exc:
        return dict(result, status="RETRY" if transient(exc) else "HELD", reason=op.reason(exc))
