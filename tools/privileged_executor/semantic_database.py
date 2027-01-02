"""Governed Semantic SQL migrations. Only inventory identifiers leave the executor."""
import hashlib
import json
import os
import re
from selectors import DefaultSelector, EVENT_READ, EVENT_WRITE
import subprocess
import time

from mandate import Held, digest, need
from module_release import flyway
from module_release.contract import valid_semantic_database
from store import Journal, read, save


class CommitHeld(Held):
    """The window check denied a COMMIT that was never sent."""


def check_commit_window(guard):
    try:
        guard()
    except Held as error:
        held = CommitHeld(str(error))
        held.public_context = getattr(error, "public_context", None)
        raise held from None


def binding(cfg):
    db = cfg.get("semanticDatabase")
    need(valid_semantic_database(db), "SEMANTIC_DATABASE_PROFILE_REQUIRED")
    return db


def route(config):
    flags = [item.partition("=")[2].lower() for item in config["Env"]
             if item.partition("=")[0] == "SPRING_FLYWAY_ENABLED"]
    need(flags in ([], ["true"], ["false"]), "FLYWAY_MODE_UNPROVEN")
    return "governed-sql" if flags == ["false"] else "spring-flyway"


# Quoted function bodies are data at the outer SQL statement level.
TOKENS = re.compile(r"""--[^\r\n]*|/\*|
    (?P<tag>\$(?:[a-zA-Z_]\w*)?\$)[\s\S]*?(?P=tag)|
    [eE]'(?:\\[\s\S]|''|[^'\\])*'|'(?:''|[^'])*'|"(?:""|[^"])*"|
    [a-zA-Z_][\w$]*|\$\d+|\s+|.""", re.X)
COMMENT_BOUNDARY = re.compile(r"/\*|\*/")


def check_script(raw):
    sql = raw.decode("utf-8-sig")
    first = True
    prepared = False
    offset = 0
    while offset < len(sql):
        token = TOKENS.match(sql, offset)
        word = token[0]
        offset = token.end()
        if word == "/*":
            depth = 1
            for delimiter in COMMENT_BOUNDARY.finditer(sql, offset):
                depth += 1 if delimiter[0] == "/*" else -1
                if depth == 0:
                    offset = delimiter.end()
                    break
            need(depth == 0, "UNTERMINATED_MIGRATION_COMMENT")
            continue
        if word.isspace() or word.startswith("--"):
            continue
        upper = word.upper()
        need(word not in ("'", '"', "\\", "\x00", "$") and upper != "CONCURRENTLY"
             and not (first and upper in ("COMMIT", "BEGIN", "END", "ABORT", "ROLLBACK", "START"))
             and not (prepared and upper == "TRANSACTION"),
             "NONTRANSACTIONAL_MIGRATION_DENIED")
        prepared = first and upper == "PREPARE"
        first = word == ";"


def reviewed(doc, manifest):
    scripts = {}
    rows = flyway.inventory(doc, scripts=scripts)
    actual = [{"name": name, "sha256": hashlib.sha256(raw).hexdigest()} for name, raw in scripts.items()]
    need(isinstance(manifest, list) and all(isinstance(r, dict) and isinstance(r.get("name"), str) for r in manifest)
         and sorted(actual, key=lambda r: r["name"]) == sorted(manifest, key=lambda r: r["name"]),
         "SEMANTIC_MIGRATION_INVENTORY_DRIFT")
    return rows, scripts


def prefix(facts, rows, schema):
    history = [] if facts["history"] is None else facts["history"]
    need(isinstance(history, list) and re.fullmatch(r"[0-9]+", facts["databaseOid"]), "FLYWAY_HISTORY_UNPROVEN")
    # Flyway may record schema creation as the first, unversioned marker.
    marker = history[:1] if history and history[0]["type"] == "SCHEMA" else []
    if marker:
        need(marker == [{"version": None, "type": "SCHEMA", "script": f'"{schema}"',
                         "checksum": None, "success": True}] and marker[0]["success"] is True,
             "FLYWAY_HISTORY_UNPROVEN")
    applied = history[len(marker):]
    need(applied == rows[:len(applied)] and all(r["success"] is True and type(r["checksum"]) is int for r in applied),
         "FLYWAY_HISTORY_NOT_EXACT_PREFIX")
    return marker, len(applied)


class Database:
    def __init__(self, cfg):
        self.db = binding(cfg)
        db = self.db
        self.args = ["/usr/bin/docker", "--host", "unix://" + cfg["socket"], "exec", "-i", db["postgresCid"],
                     "psql", "-X", "-wqAt", "-v", "ON_ERROR_STOP=1", "-h", db["socket"], "-U", db["user"],
                     "-d", db["database"], "-v", "schema=" + db["schema"]]

    def psql(self, sql, *, observe=False, deadline=None):
        try:
            result = subprocess.run(self.args, input=sql.encode(), stderr=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE if observe else subprocess.DEVNULL,
                                    timeout=observation_timeout(deadline) if observe else 75)
        except (OSError, subprocess.TimeoutExpired):
            raise Held("SEMANTIC_DATABASE_OUTCOME_UNPROVEN") from None
        need(result.returncode == 0, "SEMANTIC_DATABASE_READ_FAILED" if observe else "SEMANTIC_DATABASE_MIGRATION_HELD")
        if observe:
            need(0 < len(result.stdout) <= 1 << 20, "FLYWAY_HISTORY_UNPROVEN")
            return json.loads(result.stdout)

    def history(self, *, deadline=None):
        return self.psql(flyway.SQL, observe=True, deadline=deadline)

    def guarded_commit(self, sql, guard):
        ready = b"OUF_MIGRATION_READY\n"
        pending = memoryview((sql + "SELECT 'OUF_MIGRATION_READY';\n").encode())
        deadline = time.monotonic() + 75
        denied = "SEMANTIC_DATABASE_MIGRATION_HELD"

        def remaining():
            return max(0, deadline - time.monotonic())

        try:
            with subprocess.Popen(self.args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, bufsize=0) as process, DefaultSelector() as io:
                try:
                    os.set_blocking(process.stdin.fileno(), False)
                    io.register(process.stdin, EVENT_WRITE)
                    while pending:
                        need(io.select(remaining()), "SEMANTIC_DATABASE_OUTCOME_UNPROVEN")
                        pending = pending[os.write(process.stdin.fileno(), pending):]
                    io.unregister(process.stdin)
                    io.register(process.stdout, EVENT_READ)
                    received = b""
                    while len(received) < len(ready):
                        need(io.select(remaining()), "SEMANTIC_DATABASE_OUTCOME_UNPROVEN")
                        chunk = os.read(process.stdout.fileno(), len(ready) - len(received))
                        received += chunk
                        need(chunk and ready.startswith(received), denied)
                    # psql has finished the SQL and still owns the uncommitted transaction.
                    check_commit_window(guard)
                    need(os.write(process.stdin.fileno(), b"COMMIT;\n") == len(b"COMMIT;\n"), denied)
                    process.stdin.close()
                    need(process.wait(timeout=remaining()) == 0, denied)
                finally:
                    # EOF without COMMIT closes the session and rolls back the row.
                    process.stdin.close()
                    if process.poll() is None:
                        try:
                            process.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            process.kill()
        except (OSError, subprocess.TimeoutExpired):
            raise Held("SEMANTIC_DATABASE_OUTCOME_UNPROVEN") from None

    def apply_one(self, before, row, raw, *, commit_guard=None):
        # Recheck the complete approved prefix *under the history-table lock*.
        # SPI executes reviewed bytes as SQL and cannot terminate our transaction.
        # The script never becomes psql input (including backslashes and variables).
        schema = self.db["schema"]
        table = f'"{schema}".flyway_schema_history'
        history = flyway.HISTORY_QUERY.replace(':"schema".flyway_schema_history', table)
        expected = json.dumps(before).encode().hex()
        body = raw.decode("utf-8-sig").encode().hex()
        name = row["script"]
        description = name.split("__", 1)[1][:-4].replace("_", " ")
        need(len(description) <= 200 and len(name) <= 1000, "FLYWAY_FILENAME_TOO_LONG")
        sql = f"""BEGIN;
SET LOCAL lock_timeout='5s';
SET LOCAL statement_timeout='60s';
SET LOCAL standard_conforming_strings=on;
SET LOCAL search_path=pg_catalog;
LOCK TABLE {table} IN SHARE ROW EXCLUSIVE MODE;
DO $ouf$ DECLARE started timestamptz; BEGIN
 IF ({history})::jsonb IS DISTINCT FROM convert_from(decode('{expected}','hex'),'UTF8')::jsonb THEN
   RAISE EXCEPTION 'history drift';
 END IF;
 PERFORM set_config('search_path','"{schema}"',true);
 started := clock_timestamp();
 EXECUTE pg_catalog.convert_from(pg_catalog.decode('{body}','hex'),'UTF8');
 INSERT INTO {table}(installed_rank,version,description,type,script,checksum,installed_by,execution_time,success)
 SELECT coalesce(max(installed_rank),0)+1,'{row["version"]}','{description}','SQL','{name}',{row["checksum"]},
        current_user,floor(extract(epoch FROM (clock_timestamp()-started))*1000)::int,true FROM {table};
END $ouf$;
"""
        if commit_guard is None:
            self.psql(sql + "COMMIT;")
        else:
            self.guarded_commit(sql, commit_guard)


def proposal(database, rows, scripts):
    facts = database.history()
    marker, count = prefix(facts, rows, database.db["schema"])
    for row in rows[count:]:
        check_script(scripts[row["script"]])
    return {"binding": digest(database.db), "databaseOid": facts["databaseOid"], "marker": marker,
            "applied": count, "rows": rows, "inventory": digest({n: hashlib.sha256(s).hexdigest() for n, s in scripts.items()})}


def applied_migrations(database, plan):
    facts = database.history()
    marker, count = prefix(facts, plan["rows"], database.db["schema"])
    need(digest(database.db) == plan["binding"] and facts["databaseOid"] == plan["databaseOid"]
         and marker == plan["marker"] and count >= plan["applied"], "SEMANTIC_MIGRATION_PLAN_DRIFT")
    return plan["rows"][:count]


def apply(root, run, database, plan, rows, scripts, guard, *, effect_guard=None):
    current = proposal(database, rows, scripts)
    need({**current, "applied": plan["applied"]} == plan and current["applied"] >= plan["applied"],
         "SEMANTIC_MIGRATION_PLAN_DRIFT")
    count = current["applied"]
    journal = Journal(root / ("semantic-db-" + digest([database.db, plan["databaseOid"]])))
    for index, row in enumerate(rows):
        # Stable identity across dispatches, including a fresh plan after a lost receipt.
        before = {"databaseOid": plan["databaseOid"], "history": plan["marker"] + rows[:index] or None}
        effect = {"before": digest(before), "migration": row, "sha256": hashlib.sha256(scripts[row["script"]]).hexdigest()}
        name = "sql-" + digest(effect)
        claim, receipt = (journal.path / (name + suffix) for suffix in (".claim", ".receipt"))
        if index < count:
            if claim.exists():
                need(read(claim) == effect, "MIGRATION_CLAIM_DRIFT")
                if not receipt.exists():
                    save(receipt, {"planSha256": digest(effect), "result": row})
                need(read(receipt) == {"planSha256": digest(effect), "result": row}, "MIGRATION_RECEIPT_DRIFT")
            else:
                need(index < plan["applied"] and not receipt.exists(), "UNCLAIMED_MIGRATION")
            continue
        guard()
        need(not receipt.exists(), "MIGRATION_RECEIPT_HISTORY_DRIFT")
        # A fresh approved dispatch may retry an absent row. Its transaction must
        # acquire the same table lock and still observe the exact before-state.
        if claim.exists():
            need(read(claim) == effect, "MIGRATION_CLAIM_DRIFT")
        else:
            save(claim, effect)
        attempt = journal.path / (name + "-" + run + ".attempt")
        need(not attempt.exists(), "MIGRATION_ATTEMPT_REQUIRES_FRESH_REVIEW")
        save(attempt, {"claim": digest(effect), "plan": digest(plan), "run": run})
        try:
            if effect_guard is not None:
                check_commit_window(effect_guard)
            database.apply_one(before, row, scripts[row["script"]], commit_guard=effect_guard)
            now = database.history()
            need(now == {"databaseOid": plan["databaseOid"], "history": plan["marker"] + rows[:index+1]},
                 "MIGRATION_EFFECT_UNPROVEN")
        except Held as error:
            save(attempt.with_suffix(".failure"), {"status": "HELD", "claim": digest(effect), "reason": str(error)})
            raise
        save(receipt, {"planSha256": digest(effect), "result": row})
    verify(database, plan)
    guard()


def verify(database, plan, *, deadline=None):
    need(current_history(database, deadline) == {"databaseOid": plan["databaseOid"], "history": plan["marker"] + plan["rows"]},
         "SEMANTIC_MIGRATION_INCOMPLETE")


def current_history(database, deadline):
    return database.history() if deadline is None else database.history(deadline=deadline)


def observation_timeout(deadline):
    timeout = 12 if deadline is None else min(12, deadline - time.monotonic())
    need(timeout > 0, "INGRESS_WINDOW_EXPIRED")
    return timeout


# D-213. The ordinary T2 books own the pair and the signal. No migration
# proposal, drain command or activation is ever submitted to the origin.
def generation_profile(cfg):
    profile = cfg.get("modules", {}).get("semantic", {})
    if "generation" not in profile:
        return None
    from module_release import contract
    contract.validate(profile)
    binding = profile["migration"]["flyway"]
    queue = cfg["queue"]
    need(profile["module"] == "semantic" and profile["dockerSocket"] == cfg["socket"]
         and profile["container"] == cfg["originalProfile"]["containerName"]
         and profile["ci"] == cfg["nextSuccessorImage"]["ci"]
         and profile["ci"]["manifestSchema"] == contract.SEMANTIC_SCHEMA
         and binding["schema"] == "ouf_sem" and "locations" not in binding
         and binding["effectiveDatasource"] == "profile-env"
         and all(queue[k] == binding[k] for k in ("database", "socket"))
         and queue["container"] == binding["postgresCid"]
         and "rowModel" not in cfg.get("semantic", {})
         and "configDelta" not in profile and "install" not in profile
         and all(contract.matches(contract.SHA, profile.get(k))
                 for k in ("semanticFrameSha256", "semanticMigrationsSha256")),
         "SEMANTIC_GENERATION_PROFILE")
    return profile


def generation_receipt(profile, site, old):
    from module_release import generation
    from module_release.docker import Docker
    need(old["Id"] == site["originalCid"] and old["Image"] == profile["oldImage"], "ORIGIN_CHANGED")
    source = generation.origin(profile, Docker(profile), old)
    receipt = generation.approved_target(profile, source)
    need(digest(receipt) == site["generation"]["receiptSha256"], "BOOTSTRAP_RECEIPT_MISMATCH")


def generation_queue(cfg, pair):
    from queue_inventory import Queue
    target = pair["destination"]
    return Queue(dict(cfg["queue"], container=target["postgresCid"], database=target["database"],
                      role=target["role"], socket="/var/run/postgresql"), cfg["socket"], peer=True)


def active_frame(queue, oid, *, deadline=None, quiescent=True):
    quiet = "ouf_sem.discovery_quiescent()" if quiescent else "true"
    rows = queue.query(f"""SELECT json_build_object(
        'oid',(SELECT oid::text FROM pg_database WHERE datname=current_database()),
        'generation',generation,'digest',configuration_digest,
        'state',ouf_sem.discovery_frame_state(f),'quiet',{quiet})
        FROM ouf_sem.discovery_frame f WHERE NOT urgent AND (state<>'ACTIVE' OR deadline IS NULL)""",
        deadline=deadline)
    reason = "SEMANTIC_DISCOVERY_FRAME_DRIFT"
    need(len(rows) == 1, reason)
    row = rows[0]
    need(row["oid"] == oid and type(row["generation"]) is int and row["generation"] >= 0
         and re.fullmatch("[0-9a-f]{64}", row["digest"]) and type(row["quiet"]) is bool
         and row["state"] in ("ACTIVE", "DRAINING", "DRAINED"), reason)
    if row["state"] != "ACTIVE" or not row["quiet"]:
        raise TimeoutError("Attesa frame Semantic")
    return {k: row[k] for k in ("oid", "generation", "digest")}


def full_inventory(rows):
    need(rows and all(r["version"] == str(i) for i, r in enumerate(rows, 1)),
         "SEMANTIC_MIGRATION_INVENTORY_DRIFT")
    return {"count": len(rows), "historySha256": flyway.digest(rows)}


def generation_plan(cfg, queue, old, frame):
    from module_release import generation
    from module_release.docker import Docker
    p = generation_profile(cfg)
    image = frame["successorImage"]
    need(old["Image"] == p["oldImage"] and image["ci"] == p["ci"]
         and digest(sorted(image["migrations"], key=lambda r: r["name"])) == p["semanticMigrationsSha256"]
         and route(frame["request"]) == "spring-flyway", "SEMANTIC_GENERATION_PROFILE")
    rt = Docker(p)
    pair = generation.plan_binding(p, rt, old, frame["request"], {})
    origin, target = pair["origin"], pair["destination"]
    need(origin["postgresCid"] != target["postgresCid"] and origin["system"] != target["system"],
         "SAME_POSTGRES_INSTANCE")
    rows, _ = reviewed(old, frame["predecessorImage"]["migrations"])
    current = generation.database_read(p, rt, flyway.observe, rt, old, predecessor=True)
    need(flyway.digest(current) == origin["stateSha256"], "ORIGIN_CHANGED")
    history = current["history"]
    if history and history[0]["type"] == "SCHEMA":
        marker, history = history[0], history[1:]
        need(marker["version"] in (None, "0") and marker["checksum"] is None
             and marker["script"] in ("ouf_sem", '"ouf_sem"'), "FLYWAY_HISTORY_UNPROVEN")
    need(history == rows and rows, "ORIGIN_CHANGED")
    return dict(pair, sourceFrame=active_frame(queue, origin["databaseOid"]),
                targetFrame=p["semanticFrameSha256"])


def verify_generation(cfg, queue, plan, *, candidate=None, proof=None, deadline=None):
    from module_release import generation
    from module_release.docker import Docker
    p = generation_profile(cfg)
    pair = plan["semanticGeneration"]
    rt = Docker(p)
    old = plan["template"]
    binding = {"generation": pair}
    generation.verify_origin(p, rt, old, binding)
    need(active_frame(queue, pair["origin"]["databaseOid"], deadline=deadline) == pair["sourceFrame"],
         "ORIGIN_CHANGED")
    if candidate is None:
        return
    if proof is None:
        generation.verify_empty(p, rt, old, binding, candidate, probe=True)
        return
    generation.verify_ready(p, rt, old, candidate, binding, proof)
    target = pair["destination"]
    current = generation_queue(cfg, pair)
    observed = active_frame(current, target["databaseOid"], deadline=deadline)
    need(observed["generation"] == 0 and observed["digest"] == pair["targetFrame"] == p["semanticFrameSha256"],
         "SEMANTIC_DISCOVERY_FRAME_DRIFT")
    need(not current.snapshot(deadline=deadline), "QUEUE_NOT_EMPTY")
