"""R-033 read-only PostgreSQL checks for release and batch return."""
import json
import subprocess
from urllib.parse import parse_qsl, unquote, urlsplit

from .contract import SHA, digest, matches, require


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
    result = subprocess.run(args, input=sql.encode(), stdout=subprocess.PIPE,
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


# PostgreSQL 16+, first match wins. Only skip rules for other literal
# login names. Groups, regexes and broad selectors cannot precede this block.
RESERVATION = """
 (WITH rules AS (
    SELECT row_number() OVER (ORDER BY rule_number) AS pos, *
    FROM pg_hba_file_rules
    WHERE error IS NOT NULL OR user_name IS NULL OR :'role'=ANY(user_name)
       OR EXISTS (SELECT FROM unnest(user_name) u WHERE u='all' OR u !~ '^[a-z_][a-z0-9_]*$')
  )
  SELECT count(*) = 3 AND bool_and((error IS NULL AND options IS NULL
    AND user_name = ARRAY[:'role']::text[] AND
    CASE pos
      WHEN 1 THEN type='hostssl' AND database=ARRAY[:'db']::text[]
                  AND address=:'ip' AND netmask='255.255.255.255'
                  AND auth_method IN ('cert','scram-sha-256')
      WHEN 2 THEN type='host' AND database=ARRAY['all'] AND address='all' AND auth_method='reject'
      WHEN 3 THEN type='local' AND database=ARRAY['all'] AND auth_method='reject'
    END) IS TRUE)
  FROM rules WHERE pos<=3)
 AND NOT EXISTS (SELECT FROM pg_hba_file_rules WHERE error IS NOT NULL
                 OR (pg_stat_file(file_name)).modification >= pg_conf_load_time())
"""

# Inspect the whole database, including objects outside the application schema.
# PostgreSQL reserves OIDs below FirstNormalObjectId for system objects.
GENERATION_SQL = """
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
SELECT json_build_object(
 'system',(SELECT system_identifier::text FROM pg_control_system()),
 'databaseOid',d.oid::text, 'roleOid',r.oid::text,
 'reserved', """ + RESERVATION + """,
 'marker',shobj_description(r.oid,'pg_authid'),
 'isolated', CASE WHEN :'source'='' THEN true ELSE NOT has_database_privilege(r.oid, :'source', 'CONNECT') END,
 'foreignSessions', EXISTS (SELECT FROM pg_stat_activity WHERE datid=d.oid
                            AND pid<>pg_backend_pid() AND usesysid IS DISTINCT FROM r.oid),
 'idle', NOT EXISTS (SELECT FROM pg_stat_activity WHERE (datid=d.oid OR usesysid=r.oid)
                     AND pid<>pg_backend_pid())
     AND NOT EXISTS (SELECT FROM pg_prepared_xacts WHERE database=d.datname),
 'exclusive', d.datdba=r.oid AND r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolcreatedb
     AND NOT r.rolcreaterole AND NOT r.rolreplication AND NOT r.rolbypassrls
     AND NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid=r.oid OR member=r.oid)
     AND NOT EXISTS (SELECT FROM aclexplode(coalesce(d.datacl,acldefault('d',d.datdba)))
                     WHERE privilege_type='CONNECT' AND grantee NOT IN (r.oid,current_user::regrole::oid)),
 'empty', NOT EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN
                     ('public','information_schema','pg_catalog','pg_toast') AND nspname !~ '^pg_(toast_)?temp_[0-9]+$')
     AND NOT EXISTS (SELECT FROM pg_class WHERE oid>=16384)
     AND NOT EXISTS (SELECT FROM pg_proc WHERE oid>=16384)
     AND NOT EXISTS (SELECT FROM pg_type WHERE oid>=16384)
     AND NOT EXISTS (SELECT FROM pg_extension WHERE extname<>'plpgsql')
     AND NOT EXISTS (SELECT FROM pg_depend WHERE objid>=16384)
     AND NOT EXISTS (SELECT FROM pg_largeobject_metadata)
     AND NOT EXISTS (SELECT FROM pg_default_acl)
     AND NOT EXISTS (SELECT FROM pg_publication)
     AND NOT EXISTS (SELECT FROM pg_foreign_server)
     AND NOT EXISTS (SELECT FROM pg_event_trigger))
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
        args[-4:-4] = ["-v", "source=" + (target["source"] or ""), "-v", "db=" + target["database"],
                       "-v", "ip=" + target["ip"]]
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
    password = (g["environment"].get(db.get("passwordEnv")) if db
                else unquote(url.password or ""))
    env = {"PGHOSTADDR": address, "PGSSLMODE": "verify-full", "PGSSLROOTCERT": "system",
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
