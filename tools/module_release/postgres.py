"""R-033 read-only PostgreSQL checks for release and batch return."""
from contextlib import contextmanager
import json
import re
import select
import subprocess
from urllib.parse import parse_qsl, unquote, urlsplit

from .contract import SHA, digest, matches, require


def reading_denied(result):
    return re.search(rb"(?i)password authentication failed|no password supplied|certificate verify failed|"
                     rb"definition of service|service file|no pg_hba|does not match host", result.stderr or b"")


def reading_wait(result):
    """psql con VERBOSITY=verbose. Non riportare mai il testo diagnostico."""
    error = result.stderr or b""
    if reading_denied(result):
        return False
    return result.returncode == 2 or bool(re.search(rb"\b(08...|40...|53...|55P03|57014|57P0[123])\b", error))


SQL = """SET LOCAL statement_timeout='5s';
SET LOCAL timezone='UTC';
SET LOCAL search_path=pg_catalog;
WITH relations AS (
  SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='ouf_mcp'
), shape(item) AS (
  SELECT json_build_array('relation',relname,relkind)::text FROM relations
  UNION ALL
  SELECT json_build_array('row_security',relname,relrowsecurity,relforcerowsecurity)::text
    FROM relations WHERE relrowsecurity OR relforcerowsecurity
  UNION ALL
  SELECT json_build_array('policy',tablename,policyname,permissive,cmd,
    ARRAY(SELECT role_name FROM unnest(roles) AS role_name ORDER BY role_name COLLATE "C"),
    qual,with_check)::text FROM pg_policies WHERE schemaname='ouf_mcp'
  UNION ALL
  SELECT json_build_array('column',r.relname,a.attname,a.attnum,format_type(a.atttypid,a.atttypmod),
    a.attnotnull,a.attidentity,a.attgenerated,pg_get_expr(d.adbin,d.adrelid))::text
    FROM relations r JOIN pg_attribute a ON a.attrelid=r.oid
    LEFT JOIN pg_attrdef d ON (d.adrelid,d.adnum)=(r.oid,a.attnum)
    WHERE a.attnum>0 AND NOT a.attisdropped
  UNION ALL
  SELECT json_build_array('constraint',r.relname,k.conname,pg_get_constraintdef(k.oid))::text
    FROM relations r JOIN pg_constraint k ON k.conrelid=r.oid
  UNION ALL
  SELECT json_build_array('index',r.relname,pg_get_indexdef(i.indexrelid))::text
    FROM relations r JOIN pg_index i ON i.indrelid=r.oid
  UNION ALL
  SELECT json_build_array('view',relname,pg_get_viewdef(oid))::text FROM relations WHERE relkind IN ('v','m')
  UNION ALL
  SELECT json_build_array('trigger',r.relname,t.tgname,t.tgenabled,pg_get_triggerdef(t.oid))::text
    FROM relations r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
  UNION ALL
  SELECT json_build_array('routine',pg_get_functiondef(p.oid))::text
    FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='ouf_mcp' AND p.prokind IN ('f','p','w')
)
SELECT json_build_object('databaseOid',(SELECT oid::text FROM pg_database WHERE datname=current_database()),
 'tables',to_regclass('ouf_mcp.profile_analysis') IS NOT NULL
     AND to_regclass('ouf_mcp.profile_analysis_task') IS NOT NULL,
 'schema',(SELECT json_agg(item ORDER BY item COLLATE "C") FROM shape),
 'history',(SELECT json_agg(json_build_array(version,checksum,applied_at) ORDER BY version)
              FROM ouf_mcp.schema_migration)"""

# The batch start transaction inserts columns (and a mandate when enabled).
# A new decision inserts a receipt before it can enqueue a worker effect.
# Revoking those INSERTs leaves the existing work claim and completion paths
# available for draining. The final fence revokes writes on all batch tables.
BATCH_RETURN_SQL = """
, 'batchReturn', (
  WITH targets AS (
    SELECT c.oid, c.relowner, c.relname IN
      ('analysis_batch_column','analysis_batch_mandate','analysis_batch_receipt') AS admission
    FROM relations c
    WHERE c.relkind='r' AND c.relname IN (
      'analysis_batch_column','analysis_batch_mandate','analysis_batch_receipt',
      'analysis_batch_choice','analysis_batch_hold','analysis_batch_offer',
      'analysis_batch_review_item','analysis_batch_route_pause','analysis_batch_traffic')
  ), roles AS (
    SELECT oid, rolsuper, rolcreaterole FROM pg_roles
    WHERE pg_has_role(session_user,oid,'MEMBER')
  ), privileges AS (
    SELECT admission, has_any_column_privilege(r.oid,t.oid,'INSERT') AS inserts,
      r.rolsuper OR r.rolcreaterole OR r.oid=t.relowner
      OR has_any_column_privilege(r.oid,t.oid,'UPDATE,REFERENCES')
      OR has_table_privilege(r.oid,t.oid,'DELETE,TRUNCATE,TRIGGER') AS other_writes
    FROM targets t CROSS JOIN roles r
  )
  SELECT json_build_object(
    'primary', NOT pg_is_in_recovery() AND current_user=session_user,
    'admissionsClosed', (SELECT count(*)=9 FROM targets)
      AND NOT EXISTS (SELECT FROM privileges WHERE admission AND inserts),
    'writerFenced', (SELECT count(*)=9 FROM targets)
      AND NOT EXISTS (SELECT FROM privileges WHERE inserts OR other_writes),
    'drained', NOT EXISTS (SELECT FROM ouf_mcp.analysis_batch_column WHERE state IN ('PENDING','RUNNING'))
      AND NOT EXISTS (SELECT FROM ouf_mcp.analysis_batch_choice WHERE effect_state='PENDING')
      AND NOT EXISTS (SELECT FROM ouf_mcp.analysis_batch_mandate
        WHERE state='PENDING' OR control_fence IS NOT NULL OR control_due IS NOT NULL)
      AND NOT EXISTS (SELECT FROM pg_locks WHERE database=(SELECT oid FROM pg_database
        WHERE datname=current_database()) AND relation IN (SELECT oid FROM targets)
        AND mode IN ('RowShareLock','RowExclusiveLock')))
)"""


def database_target(binding, old, pg, *, batch_return=False):
    require(pg["Id"] == binding["postgresCid"] and pg["State"]["Running"], "POSTGRES_CHANGED")
    values = [v.partition("=")[2] for v in old["Config"]["Env"] if v.partition("=")[0] == binding["urlEnv"]]
    require(len(values) == 1, "DATABASE_BINDING_REQUIRED")
    url = urlsplit(values[0])
    role, name = unquote(url.username or ""), unquote(url.path[1:])
    overrides = {"host", "hostaddr", "port", "user", "password", "dbname", "database", "service", "servicefile"}
    if batch_return:
        overrides.update(("options", "role", "session_authorization"))
    require(url.scheme in ("postgres", "postgresql") and not url.fragment and
            all(matches(r"[a-z_][a-z0-9_]{0,62}", v) for v in (role, name)) and
            all(k.lower() not in overrides
                for k, _ in parse_qsl(url.query, keep_blank_values=True)), "DATABASE_BINDING_CHANGED")
    networks = {ep["NetworkID"] for ep in old["NetworkSettings"]["Networks"].values()}
    require(any(ep["NetworkID"] in networks and url.hostname in
                [pg["Name"].lstrip("/"), ep["IPAddress"], *(ep.get("Aliases") or []), *(ep.get("DNSNames") or [])]
                for ep in pg["NetworkSettings"]["Networks"].values()), "DATABASE_HOST_CHANGED")
    return url, role, name


# A read alone races with a new admission. SHARE conflicts with writers, not
# with the read-only history checks. No privilege change survives the session.
ADMISSION = """BEGIN;
SET LOCAL statement_timeout='5s';
SET LOCAL idle_in_transaction_session_timeout='90s';
SET LOCAL row_security=off;
LOCK TABLE ouf_mcp.tool_attempt, ouf_mcp.budget_reservation,
 ouf_mcp.analysis_batch_column, ouf_mcp.analysis_batch_choice,
 ouf_mcp.analysis_batch_mandate, ouf_mcp.analysis_batch_receipt IN SHARE MODE NOWAIT;
SELECT CASE
 WHEN EXISTS (SELECT FROM ouf_mcp.budget_reservation WHERE state='RESERVED') THEN 'MCP_RESERVATIONS_PENDING'
 WHEN EXISTS (SELECT FROM ouf_mcp.tool_attempt WHERE completed_at IS NULL OR state='UNKNOWN')
   OR EXISTS (SELECT FROM ouf_mcp.analysis_batch_column WHERE state IN ('PENDING','RUNNING'))
   OR EXISTS (SELECT FROM ouf_mcp.analysis_batch_choice WHERE effect_state='PENDING')
   OR EXISTS (SELECT FROM ouf_mcp.analysis_batch_mandate
              WHERE state='PENDING' OR control_fence IS NOT NULL OR control_due IS NOT NULL)
 THEN 'MCP_WORK_PENDING' ELSE 'DRAINED' END;
"""


@contextmanager
def admission(rt, old):
    """WAITING -> DRAINED -> STOPPED. EOF rolls the transaction back on interruption."""
    from .generation import Retry
    db = rt.p["migration"]["database"]
    pg = rt.inspect(db["postgresCid"])
    url, role, name = database_target(db, old, pg, batch_return=True)
    require(name == db["database"] and role == db["role"] and url.query == "sslmode=verify-full",
            "DATABASE_BINDING_CHANGED")
    args = ["/usr/bin/docker", "--host", "unix://" + rt.p["dockerSocket"], "exec", "-i", "-u", "postgres",
            pg["Id"], "psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres",
            "-h", db["socket"], "-p", str(url.port or 5432), "-d", name]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as pgsql:
        def query(sql):
            try:
                pgsql.stdin.write(sql.encode())
                pgsql.stdin.flush()
                if select.select([pgsql.stdout], [], [], 12)[0]:
                    line = pgsql.stdout.readline(128)
                    if line:
                        return line.decode("ascii").strip()
            except OSError:
                pass
            raise Retry("MCP_ADMISSION_UNAVAILABLE")

        def confirm():
            # The same transaction must still own the locks just before STOP.
            if query("""SELECT count(DISTINCT relation)=6 FROM pg_locks
 WHERE pid=pg_backend_pid() AND mode='ShareLock' AND granted
 AND relation IN ('ouf_mcp.tool_attempt'::regclass, 'ouf_mcp.budget_reservation'::regclass,
                  'ouf_mcp.analysis_batch_column'::regclass, 'ouf_mcp.analysis_batch_choice'::regclass,
                  'ouf_mcp.analysis_batch_mandate'::regclass, 'ouf_mcp.analysis_batch_receipt'::regclass);
""") != "t":
                raise Retry("MCP_ADMISSION_UNAVAILABLE")

        try:
            state = query(ADMISSION)
            if state in ("MCP_WORK_PENDING", "MCP_RESERVATIONS_PENDING"):
                raise Retry(state)
            require(state == "DRAINED", "MCP_ADMISSION_UNPROVEN")
            yield confirm
        finally:
            try:
                pgsql.stdin.close()
                pgsql.wait(timeout=12)
            except (OSError, subprocess.TimeoutExpired):
                pgsql.kill()


def database_snapshot(engine_socket, binding, old, pg, *, batch_return=False, sql=None, observer=None):
    url, role, name = database_target(binding, old, pg, batch_return=batch_return)
    args = ["/usr/bin/docker", "--host", "unix://" + engine_socket, "exec", "-i", pg["Id"], "psql",
            "-XwqAt", "-v", "ON_ERROR_STOP=1", "-h", binding["socket"], "-p", str(url.port or 5432),
            "-U", observer or role, "-d", name]
    if sql is None:
        sql = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;\n"
        if batch_return:
            # PostgreSQL rejects reads subject to RLS instead of returning filtered rows.
            sql += "SET LOCAL row_security=off;\n"
        sql += SQL + (BATCH_RETURN_SQL if batch_return else "") + ");\nROLLBACK;"
    result = subprocess.run(socket_user(args, observer), input=sql.encode(), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=12)
    require(result.returncode == 0 and len(result.stdout) <= 4 << 20, "DATABASE_READ_FAILED")
    return json.loads(result.stdout)


def observed_state(value):
    rows = value["history"]
    require(value["tables"] is True and value["databaseOid"] and isinstance(rows, list)
            and all(isinstance(row, list) and len(row) == 3 and type(row[0]) is int and row[0] == i
                    and matches(SHA, row[1]) and isinstance(row[2], str) and row[2]
                    for i, row in enumerate(rows, 1)) and isinstance(value["schema"], list) and value["schema"]
            and all(isinstance(item, str) for item in value["schema"]), "DATABASE_CHANGED")
    return {"databaseOid": value["databaseOid"], "history": rows, "schema": sorted(map(digest, value["schema"]))}


def observe(rt, old):
    return observed_state(rt.database(old))


def verify(rt, old, baseline, migration, *, migrated=False, additive_routines=()):
    verify_state(observe(rt, old), baseline, migration, migrated=migrated, additive_routines=additive_routines)


def verify_state(now, baseline, migration, *, migrated, additive_routines=()):
    items = migration["migrations"] if migrated else []
    if additive_routines:
        require(all(item in now["schema"] for item in additive_routines), "DATABASE_CHANGED")
        expected = migration["targetSchemaSha256"] if items else digest(baseline["schema"])
        if digest(now["schema"]) != expected:
            for item in additive_routines:
                now["schema"].remove(item)
    if not items:
        require(now == baseline, "DATABASE_CHANGED")
        return
    before = baseline["history"]
    added = [{"version": row[0], "checksum": row[1]} for row in now["history"][len(before):]]
    require(now["databaseOid"] == baseline["databaseOid"] and now["history"][:len(before)] == before
            and added == items and set(baseline["schema"]) <= set(now["schema"])
            and digest(now["schema"]) == migration["targetSchemaSha256"], "DATABASE_CHANGED")


# Pin the set of object identities immediately after approved administrative
# preparation. PostGIS and 032 are part of that baseline, never blanket exemptions.
INVENTORY = """
SELECT encode(sha256(convert_to(coalesce(string_agg(item, ',' ORDER BY item COLLATE "C"), ''), 'UTF8')), 'hex')
FROM (
 SELECT DISTINCT classid::text || '/' || objid::text AS item FROM pg_depend WHERE objid>=16384
 UNION SELECT 'lo/' || oid::text FROM pg_largeobject_metadata
) objects
"""

GENERATION_SQL = """
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
SELECT json_build_object(
 'system',(SELECT system_identifier::text FROM pg_control_system()),
 'databaseOid',d.oid::text, 'roleOid',r.oid::text,
 'marker',shobj_description(r.oid,'pg_authid'),
 'extensions',(SELECT coalesce(json_object_agg(e.extname,n.nspname),'{}'::json)
                FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace
                WHERE e.extname<>'plpgsql' OR n.nspname<>'pg_catalog'),
 'exclusive', d.datdba=r.oid AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolcreatedb
     AND NOT r.rolcreaterole AND NOT r.rolreplication AND NOT r.rolbypassrls
     AND NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid=r.oid OR member=r.oid)
     AND NOT EXISTS (SELECT FROM aclexplode(coalesce(d.datacl,acldefault('d',d.datdba)))
                     WHERE privilege_type='CONNECT' AND grantee<>r.oid),
 'empty', shobj_description(d.oid,'pg_database')=('inventory/' || (""" + INVENTORY + """)))
FROM pg_database d JOIN pg_roles r ON r.rolname=:'role'
WHERE d.datname=current_database() AND NOT pg_is_in_recovery();
ROLLBACK;
"""


ORIGIN_SQL = """
BEGIN READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
SELECT json_build_object('system',(SELECT system_identifier::text FROM pg_control_system()),
                         'databaseOid',d.oid::text, 'roleOid',r.oid::text)
FROM pg_database d JOIN pg_roles r ON r.rolname=:'role'
WHERE d.datname=current_database() AND NOT pg_is_in_recovery();
ROLLBACK;
"""


def generation_facts(rt, binding, target, port, *, source=False):
    args = ["/usr/bin/docker", "--host", "unix://" + rt.p["dockerSocket"], "exec", "-i",
            binding["postgresCid"], "psql", "-XwqAt", "-v", "ON_ERROR_STOP=1",
            "-h", binding["socket"], "-p", str(port), "-v", "role=" + target["role"],
            "-U", target["observer"], "-d", target["database"]]
    if not source:
        args = socket_user(args, target["observer"])
    result = subprocess.run(args, input=(ORIGIN_SQL if source else GENERATION_SQL).encode(), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=12)
    if result.returncode == 2:
        raise ConnectionError
    require(result.returncode == 0 and 0 < len(result.stdout) < 4096, "DATABASE_READ_FAILED")
    return json.loads(result.stdout)


APPLICATION_SQL = """
BEGIN READ ONLY;
SET LOCAL search_path=pg_catalog;
SELECT json_build_object('database',current_database(), 'role',current_user,
       'databaseOid',d.oid::text, 'roleOid',r.oid::text,
       'marker',shobj_description(r.oid,'pg_authid'), 'ip',host(inet_client_addr()))
FROM pg_database d JOIN pg_roles r ON r.rolname=current_user
WHERE d.datname=current_database() AND NOT pg_is_in_recovery();
ROLLBACK;
"""


def application_identity(p, candidate, url, address):
    """Use the gated netns, the approved peer IP and the application's credentials."""
    g = p["generation"]
    db = p["migration"].get("flyway")
    from .generation import bootstrap_password
    password = (bootstrap_password(p) if db
                else unquote(url.password or ""))
    # Use the same pinned CA the installed application receives, including
    # inside nsenter. The Debian trust store need not include this site's CA.
    roots = [b["source"] for b in p.get("install", {}).get("binds", [])
             if b.get("target") in ("/trust/ca.pem", "/home/onboarding/.postgresql/root.crt",
                                    "/home/ouf/.postgresql/root.crt") and b.get("sha256")]
    require(len(roots) <= 1, "APPLICATION_CA_AMBIGUOUS")
    env = {"PGHOSTADDR": address, "PGSSLMODE": "verify-full", "PGSSLROOTCERT": roots[0] if roots else "system",
           "PGCONNECT_TIMEOUT": "5", "PGPASSFILE": "/dev/null"}
    if password:
        env["PGPASSWORD"] = password
    args = [p["nsenter"], "--target", str(candidate["State"]["Pid"]), "--net", "/usr/bin/psql",
            "-XwqAt", "-v", "ON_ERROR_STOP=1", "-h", url.hostname, "-p", str(url.port or 5432),
            "-U", g["role"], "-d", g["database"]]
    result = subprocess.run(args, input=APPLICATION_SQL.encode(), env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=12)
    if result.returncode == 2:
        raise ConnectionError
    require(result.returncode == 0 and 0 < len(result.stdout) < 4096, "APPLICATION_CONNECTION_UNPROVEN")
    return json.loads(result.stdout)


def socket_user(args, observer):
    # The new instance only admits administrative peer authentication locally.
    return args[:5] + ["-u", "postgres"] + args[5:] if observer == "postgres" else args
