"""Create a module database only on a receipted, separate PostgreSQL instance."""
from contextlib import contextmanager
import hashlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import subprocess
from threading import Timer

from . import instance
from .contract import SHA, digest, matches, require
from .operation import confirm, reason, reconcile, sync_dir
from .postgres import INVENTORY


CATALOG = """
BEGIN READ ONLY;
SET LOCAL search_path=pg_catalog;
SELECT json_build_object(
 'system',(SELECT system_identifier::text FROM pg_control_system()),
 'roleOid',r.oid::text, 'databaseOid',d.oid::text, 'owner',d.datdba::text,
 'pristine', NOT d.datallowconn AND d.datacl IS NULL AND NOT r.rolcanlogin
             AND NOT d.datistemplate AND d.datconnlimit=-1 AND shobj_description(d.oid,'pg_database') IS NULL,
 'safe',NOT r.rolsuper AND NOT r.rolcreatedb AND NOT r.rolcreaterole
        AND NOT r.rolreplication AND NOT r.rolbypassrls
        AND NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid=r.oid OR member=r.oid)
        AND shobj_description(r.oid,'pg_authid')=:'marker',
 'open',CASE WHEN d.datallowconn THEN NOT EXISTS (
          SELECT FROM aclexplode(coalesce(d.datacl,acldefault('d',d.datdba)))
          WHERE privilege_type='CONNECT' AND grantee<>r.oid)
        ELSE false END,
 'enabled',d.datallowconn, 'login',r.rolcanlogin)
FROM (SELECT 1) anchor
LEFT JOIN pg_roles r ON r.rolname=:'role'
LEFT JOIN pg_database d ON d.datname=:'db'
WHERE NOT pg_is_in_recovery();
ROLLBACK;
"""
ROLE = """
BEGIN;
CREATE ROLE :"role" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
COMMENT ON ROLE :"role" IS :'marker';
COMMIT;
"""
DATABASE = 'CREATE DATABASE :"db" WITH OWNER :"role" TEMPLATE template0 ALLOW_CONNECTIONS false;'
OPEN = """
BEGIN;
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
ALTER DATABASE :"db" ALLOW_CONNECTIONS true;
COMMIT;
"""


@contextmanager
def session(p, peer, marker, injected):
    if injected is not None:
        yield injected
        return
    args = instance.local(peer, peer["postgresCid"]) + [
        "-d", "postgres", "-v", "system=" + peer["system"], "-v", "source_system=" + peer["sourceSystem"],
        "-v", "role=" + p["role"], "-v", "db=" + p["database"], "-v", "marker=" + marker]
    # Noninteractive psql exits on connection loss. Never reconnect inside apply.
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL)
    timer = Timer(120, proc.kill)
    timer.start()
    try:
        with proc.stdin, proc.stdout:
            def execute(query):
                proc.stdin.write((query + "\n\\echo END\n").encode())
                proc.stdin.flush()
                rows = []
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        raise ConnectionError("BOOTSTRAP_CONNECTION_LOST")
                    if line.strip() == b"END":
                        break
                    rows.append(line)
                if query == CATALOG:
                    return json.loads(b"".join(rows))
                if rows:
                    require(rows[0].strip() != b"same", "SAME_POSTGRES_INSTANCE")
                    if rows[0].strip() == b"f":
                        raise BlockingIOError("BOOTSTRAP_BUSY")
                    require(rows[0].strip() == b"t", "BOOTSTRAP_LOCK_UNPROVEN")
            if marker:
                execute("""SELECT CASE system_identifier::text WHEN :'source_system' THEN 'same'
                    WHEN :'system' THEN CASE WHEN pg_try_advisory_lock(hashtext('module-bootstrap'),
                                         hashtext(:'db')) THEN 't' ELSE 'f' END
                    ELSE 'changed' END FROM pg_control_system();""")
            yield execute
    finally:
        try:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        finally:
            timer.cancel()


def check_source(peer):
    require(instance.system_id(peer, peer["sourceCid"]) == peer["sourceSystem"], "ORIGIN_CHANGED")


def inspect(sql, peer):
    facts = sql(CATALOG)
    require(facts["system"] != peer["sourceSystem"], "SAME_POSTGRES_INSTANCE")
    require(facts["system"] == peer["system"], "POSTGRES_CHANGED")
    return facts


def validate(p):
    ident = r"[a-z_][a-z0-9_]{0,62}"
    require(set(p) - {"admin032"} == {"instanceSha256", "role", "database", "journal", "module", "source", "ip"}
            and matches(SHA, p["instanceSha256"]) and matches(r"[a-z][a-z0-9_-]*", p["module"])
            and str(IPv4Address(p["ip"])) == p["ip"] and (p["source"] is None or matches(ident, p["source"]))
            and all(matches(ident, p[k]) and p[k] not in ("postgres", "template0", "template1", "all")
                    for k in ("role", "database"))
            and Path(p["journal"]).is_absolute() and ".." not in Path(p["journal"]).parts,
            "INVALID_BOOTSTRAP_PROFILE")
    peer = instance.approved(p)
    check_source(peer)
    return peer


def admin_sql(p):
    if "admin032" in p:
        spec = p["admin032"]
        require(p["module"] == "mcp" and set(spec) == {"path", "sha256"}
                and Path(spec["path"]).is_absolute(), "INVALID_ADMIN_032")
        raw = Path(spec["path"]).read_bytes()
        require(hashlib.sha256(raw).hexdigest() == spec["sha256"] and b"\\" not in raw,
                "ADMIN_032_CHANGED")
        # A reviewed transactional SQL artifact, not a psql script or a DSN.
        return raw.decode() + """
SELECT 1 / ((count(*)=2 AND bool_and(p.prosecdef AND NOT r.rolcanlogin
  AND r.rolname='ouf_mcp_retention_owner') AND count(DISTINCT p.pronargs)=2)::int)
FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_roles r ON r.oid=p.proowner
WHERE n.nspname='ouf_mcp' AND p.proname='purge_analysis_run_history' AND p.pronargs IN (4,5);
"""
    return "CREATE EXTENSION postgis WITH SCHEMA public;" if p["module"] == "udp" else ""


def proposal(p, peer):
    return {"operation": "module-database-bootstrap", "profileSha256": digest(p),
            "system": peer["system"], "role": p["role"], "database": p["database"],
            "module": p["module"], "source": p["source"], "ip": p["ip"],
            "sourceSystem": peer["sourceSystem"], "networkId": peer["networkId"],
            "instanceSha256": p["instanceSha256"], "postgresCid": peer["postgresCid"],
            "admin032Sha256": p.get("admin032", {}).get("sha256"),
            "stepsSha256": digest([ROLE, DATABASE, OPEN, PREPARE, admin_sql(p)])}


# The maintenance session keeps its advisory lock. In the new database check
# both identities in the same transaction as the privileged DDL and login.
PREPARE = """
BEGIN;
SET LOCAL log_statement='none';
SET LOCAL log_min_duration_statement=-1;
SET LOCAL log_min_error_statement='panic';
SET LOCAL search_path=pg_catalog,public;
SELECT 1 / (EXISTS (SELECT FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba
 WHERE d.datname=current_database() AND d.oid=:'oid' AND r.oid=:'rid' AND r.rolname=:'role'
 AND NOT r.rolcanlogin AND shobj_description(r.oid,'pg_authid')=:'marker'
 AND (SELECT system_identifier::text FROM pg_control_system())=:'system'))::int;
ADMIN_STEP
SELECT 'inventory/' || (""" + INVENTORY + """) AS baseline \\gset
COMMENT ON DATABASE :"db" IS :'baseline';
ALTER ROLE :"role" LOGIN PASSWORD 'PASSWORD_VALUE';
COMMIT;
"""


def prepare_database(p, peer, facts, root, stamp):
    secret = instance.password(root)
    if facts["login"]:
        require((root / "admin-intent.json").exists(), "ADMIN_PREPARATION_UNPROVEN")
        return
    require(not (root / "receipt.json").exists(), "BOOTSTRAP_IDENTITY_CHANGED")
    confirm(root, "admin-intent.json", {"planSha256": stamp})
    args = instance.local(peer, peer["postgresCid"]) + ["-d", p["database"]]
    for key, value in dict(oid=facts["databaseOid"], rid=facts["roleOid"], role=p["role"], db=p["database"],
                           system=peer["system"], marker="module-bootstrap/" + stamp).items():
        args.extend(["-v", key + "=" + value])
    query = PREPARE.replace("PASSWORD_VALUE", secret).replace("ADMIN_STEP", admin_sql(p))
    result = subprocess.run(args, input=query.encode(), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=120)
    require(result.returncode == 0, "ADMIN_PREPARATION_UNPROVEN")


def plan(profile, sql=None):
    try:
        peer = validate(profile)
        with session(profile, peer, "", sql) as execute:
            facts = inspect(execute, peer)
        require(facts["roleOid"] is None and facts["databaseOid"] is None, "BOOTSTRAP_NAME_OCCUPIED")
        body = proposal(profile, peer)
        return {"status": "PLANNED", "planSha256": digest(body), "plan": body}
    except OSError:
        return {"status": "RETRY", "reason": "RECONCILE_BOOTSTRAP"}
    except Exception as exc:
        return {"status": "HELD", "reason": reason(exc)}


def apply(profile, stamp, sql=None):
    try:
        peer = validate(profile)
        require(matches(SHA, stamp), "PLAN_DIGEST_REQUIRED")
        with session(profile, peer, "module-bootstrap/" + stamp, sql) as execute:
            return provision(profile, stamp, execute, peer)
    except BlockingIOError:
        return {"status": "RETRY", "reason": "BOOTSTRAP_BUSY"}
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "RETRY", "reason": "RECONCILE_BOOTSTRAP"}
    except Exception as exc:
        return {"status": "HELD", "reason": reason(exc)}


def provision(profile, stamp, sql, peer):
    root = Path(profile["journal"]) / ("bootstrap-" + stamp)
    facts = inspect(sql, peer)
    body = proposal(profile, peer)
    require(digest(body) == stamp, "PLAN_CHANGED")
    if not (root / "role-intent.json").exists():
        require(facts["roleOid"] is None and facts["databaseOid"] is None, "BOOTSTRAP_NAME_OCCUPIED")
    confirm(root.parent / ("instance-" + profile["instanceSha256"]), profile["module"] + ".bootstrap.json", stamp)
    root.mkdir(mode=0o700, exist_ok=True)
    sync_dir(root.parent)
    confirm(root, "plan.json", body)
    instance.password(root, create=True)

    def observed():
        if facts["roleOid"]:
            require(facts["safe"] is True, "BOOTSTRAP_IDENTITY_CHANGED")
        if facts["databaseOid"]:
            require(facts["roleOid"] and facts["owner"] == facts["roleOid"], "BOOTSTRAP_IDENTITY_CHANGED")
        if step != "role":
            confirm(root, "role.json", {"roleOid": facts["roleOid"]})
        if step in ("open", "admin"):
            confirm(root, "database.json", {"databaseOid": facts["databaseOid"]})
        # CREATE DATABASE cannot share a transaction with COMMENT. Under the
        # lock the marked role, owner and closed state bind the pending OID.
        if (step == "database" and facts[field] and not (root / "database.json").exists()
                or step == "open" and not facts[field]):
            require(facts["pristine"] is True and not facts["enabled"] and not facts["open"]
                    and not facts["login"], "BOOTSTRAP_ACL_CHANGED")
        if step == "database" and not facts[field]:
            require(not facts["login"], "BOOTSTRAP_ACL_CHANGED")
        if step == "admin":
            require(facts["open"] and facts["enabled"], "BOOTSTRAP_ACL_CHANGED")
        return {field: facts[field]} if facts[field] else None

    def dispatch():
        nonlocal facts
        check_source(peer)
        if step == "admin":
            prepare_database(profile, peer, facts, root, stamp)
        else:
            sql(query)
        facts = inspect(sql, peer)

    for step, query, field in (("role", ROLE, "roleOid"), ("database", DATABASE, "databaseOid"),
                               ("open", OPEN, "open"), ("admin", None, "login")):
        reconcile(root, step, {"planSha256": stamp}, observed, dispatch)
    check_source(peer)
    receipt = {"status": "CREATED", "planSha256": stamp, **body,
               "databaseOid": facts["databaseOid"], "roleOid": facts["roleOid"]}
    confirm(root, "receipt.json", receipt)
    return receipt


if __name__ == "__main__":
    raise SystemExit(instance.cli(plan, apply))
