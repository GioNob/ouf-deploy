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
from .operation import before_effect, confirm, reason, reconcile, sync_dir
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
 'enabled',d.datallowconn, 'login',r.rolcanlogin, 'connectionLimit',r.rolconnlimit)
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
        "-d", "postgres", "-v", "system=" + peer["system"], "-v", "source_system=" + (peer["sourceSystem"] or ""),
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
    if peer["sourceCid"] is None:
        require(peer["sourceSystem"] is None and peer["initialImage"] == peer["image"], "ORIGIN_CHANGED")
    else:
        require(instance.system_id(peer, peer["sourceCid"]) == peer["sourceSystem"], "ORIGIN_CHANGED")


def inspect(sql, peer):
    facts = sql(CATALOG)
    require(facts["system"] != peer["sourceSystem"], "SAME_POSTGRES_INSTANCE")
    require(facts["system"] == peer["system"], "POSTGRES_CHANGED")
    return facts


def validate_profile(p, path=Path):
    ident = r"[a-z_][a-z0-9_]{0,62}"
    require(set(p) == {"instanceSha256", "role", "database", "journal", "module", "source", "ip"}
            and matches(SHA, p["instanceSha256"]) and matches(r"[a-z][a-z0-9_-]*", p["module"])
            and str(IPv4Address(p["ip"])) == p["ip"] and (p["source"] is None or matches(ident, p["source"]))
            and all(matches(ident, p[k]) and p[k] not in ("postgres", "template0", "template1", "all")
                    for k in ("role", "database"))
            and path(p["journal"]).is_absolute() and ".." not in path(p["journal"]).parts,
            "INVALID_BOOTSTRAP_PROFILE")


def validate(p):
    validate_profile(p)
    peer = instance.approved(p)
    require(peer.get("databaseRoles", {}).get(p["module"]) == [p["database"], p["role"]]
            and ("databaseClients" not in peer or peer["databaseClients"].get(p["module"]) == p["ip"]),
            "DATABASE_ROLE_NOT_ADMITTED")
    check_source(peer)
    return peer


def admin_sql(p):
    require("admin032" not in p, "INVALID_ADMIN_032")
    return "CREATE EXTENSION postgis WITH SCHEMA public;" if p["module"] == "udp" else ""


# Number of migrations and SHA256 of their concatenated binary digests (D-129, LF).
# These bytes run in a privileged session. A profile alone cannot authorize SQL.
# Each MCP release that adds a migration adds its reviewed line here.
MCP_INVENTORIES = {
    38: "80a17c8f1feb0f09f74d27ae8251b1ee0f6a32c4815e2d37e0444d9eabda1dcf",
    39: "28667bb3a1ae3b743dd32d99fc6f91b2ca6a6f4dff38f124a59bc5c95a6f6e6f",
    40: "858c81898423f635f23c4039fa492628296c82b98736ec546e4b5dec2022bbbc",
    # 041 reconciles reads, 042 creates the singleton under SET LOCAL ROLE.
    42: "fa26470c2f0bf1fec40226ca361827646fb60d721954c3de8811c1d89aa8e4aa",
    # 043 creates the empty table that remembers when each wait began.
    43: "80d96b8dc8a92e7a84cb132521710f4156f42f2d673aad775f55ca0f35a06775",
}


def mcp_inventory(checksums):
    return hashlib.sha256(b"".join(checksums)).hexdigest() == MCP_INVENTORIES.get(len(checksums))


def mcp_scripts(migration):
    directory = Path(migration.get("sqlDirectory", ""))
    require(directory.is_absolute(), "MCP_SQL_DIRECTORY_REQUIRED")
    files = sorted(directory.glob("*.sql"))
    rows = migration["migrations"]
    require(len(files) == len(rows) and len(rows) in MCP_INVENTORIES, "MCP_INVENTORY_CHANGED")
    scripts = []
    inventory = []
    for version, (path, row) in enumerate(zip(files, rows), 1):
        body = path.read_bytes()  # Go migrationFiles.ReadFile hashes the embedded bytes.
        checksum = hashlib.sha256(body)
        require(path.name.startswith(f"{version:03d}_")
                and row == {"version": version, "checksum": checksum.hexdigest()}, "MCP_INVENTORY_CHANGED")
        inventory.append(checksum.digest())
        scripts.append(body.decode("utf-8"))
    require(mcp_inventory(inventory), "MCP_INVENTORY_CHANGED")
    return scripts


def migrate_empty(p, target):
    scripts = mcp_scripts(p["migration"])
    args = instance.local(p, target["postgresCid"]) + ["-d", target["database"]]
    for key in ("system", "databaseOid", "roleOid", "role"):
        args.extend(["-v", key + "=" + target[key]])
    args.extend(["-v", "marker=module-bootstrap/" + p["generation"]["bootstrapSha256"]])
    # Serialize with the native migrator. Recheck the receipted empty database
    # after acquiring the lock, including when a previous client lost its reply.
    sql = ["""
BEGIN;
SET LOCAL search_path=pg_catalog;
SET LOCAL lock_timeout='10s';
SELECT pg_advisory_xact_lock(73012026);
SELECT 1 / (EXISTS (SELECT FROM pg_database d JOIN pg_roles r ON r.oid=d.datdba
 WHERE d.datname=current_database() AND d.oid=:'databaseOid' AND r.oid=:'roleOid'
 AND r.rolname=:'role' AND shobj_description(r.oid,'pg_authid')=:'marker'
 AND (SELECT system_identifier::text FROM pg_control_system())=:'system'
 AND shobj_description(d.oid,'pg_database')=('inventory/' || (""" + INVENTORY + """))
 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid=r.oid OR member=r.oid)
 AND NOT r.rolsuper AND NOT r.rolcreaterole AND NOT r.rolcreatedb))::int;
CREATE ROLE ouf_mcp_evidence_ingress_role NOLOGIN;
CREATE ROLE ouf_mcp_compensation_role NOLOGIN;
CREATE ROLE ouf_mcp_maintenance_role NOLOGIN;
CREATE ROLE ouf_mcp_retention_owner NOLOGIN;
CREATE ROLE ouf_mcp_operational_audit_owner NOLOGIN;
SET LOCAL ROLE :"role";
CREATE SCHEMA ouf_mcp;
CREATE TABLE ouf_mcp.schema_migration(version integer primary key,
 checksum char(64) not null check (checksum ~ '^[0-9a-f]{64}$'),
 applied_at timestamptz not null default transaction_timestamp());
SET LOCAL search_path=pg_catalog,public;
"""]
    # ALTER FUNCTION OWNER needs SET and schema CREATE. Neither privilege
    # nor membership can become visible to another session, even on a crash.
    for version, (body, row) in enumerate(zip(scripts, p["migration"]["migrations"]), 1):
        owner = {6: "ouf_mcp_retention_owner", 7: "ouf_mcp_retention_owner",
                 12: "ouf_mcp_operational_audit_owner", 13: "ouf_mcp_retention_owner"}.get(version)
        if owner:
            sql.append(f'''RESET ROLE;
GRANT {owner} TO :"role" WITH INHERIT TRUE, SET TRUE;
SET LOCAL ROLE :"role";
GRANT CREATE ON SCHEMA ouf_mcp TO {owner};''')
        sql.append(body)
        if version == 42:
            sql.append("""SELECT 1 / (has_table_privilege(current_user,'ouf_mcp.iam_probe','SELECT')
 AND has_table_privilege(current_user,'ouf_mcp.iam_probe','UPDATE'))::int;""")
        if owner:
            sql.append(f'''REVOKE CREATE ON SCHEMA ouf_mcp FROM {owner};
RESET ROLE;
REVOKE {owner} FROM :"role";
SET LOCAL ROLE :"role";''')
        sql.append(f"INSERT INTO ouf_mcp.schema_migration(version,checksum) VALUES ({version},'{row['checksum']}');")
    sql.append("COMMIT;")
    before_effect()
    return subprocess.run(args, input="\n".join(sql).encode(), stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=120).returncode == 0


def preparation(p, peer):
    if peer.get("sourceCid") is None and peer.get("databaseRoles"):
        limit = instance.pg_capacity.CONNECTIONS[p["module"]]
        return PREPARE.replace('LOGIN PASSWORD', f'LOGIN CONNECTION LIMIT {limit} PASSWORD')
    return PREPARE


def proposal(p, peer):
    return {"operation": "module-database-bootstrap", "profileSha256": digest(p),
            "system": peer["system"], "role": p["role"], "database": p["database"],
            "module": p["module"], "source": p["source"], "ip": p["ip"],
            "sourceSystem": peer["sourceSystem"], "networkId": peer["networkId"],
            "instanceSha256": p["instanceSha256"], "postgresCid": peer["postgresCid"],
            "admin032Sha256": None,
            "stepsSha256": digest([ROLE, DATABASE, OPEN, preparation(p, peer), admin_sql(p)])}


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
    query = preparation(p, peer).replace("PASSWORD_VALUE", secret).replace("ADMIN_STEP", admin_sql(p))
    before_effect()
    result = subprocess.run(args, input=query.encode(), stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=120)
    if result.returncode == 2:
        raise ConnectionError
    require(result.returncode == 0, "ADMIN_PREPARATION_UNPROVEN")


def plan(profile, sql=None):
    try:
        peer = validate(profile)
        with session(profile, peer, "", sql) as execute:
            facts = inspect(execute, peer)
        require(facts["roleOid"] is None and facts["databaseOid"] is None, "BOOTSTRAP_NAME_OCCUPIED")
        body = proposal(profile, peer)
        return {"status": "PLANNED", "planSha256": digest(body), "plan": body}
    except (OSError, subprocess.TimeoutExpired):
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
            before_effect()
            sql(query)
        facts = inspect(sql, peer)

    for step, query, field in (("role", ROLE, "roleOid"), ("database", DATABASE, "databaseOid"),
                               ("open", OPEN, "open"), ("admin", None, "login")):
        reconcile(root, step, {"planSha256": stamp}, observed, dispatch)
    check_source(peer)
    if peer.get("sourceCid") is None and peer.get("databaseRoles"):
        require(facts.get("connectionLimit") == instance.pg_capacity.CONNECTIONS[profile["module"]],
                "POSTGRES_CONNECTION_LIMIT_DRIFT")
    receipt = {"status": "CREATED", "planSha256": stamp, **body,
               "databaseOid": facts["databaseOid"], "roleOid": facts["roleOid"]}
    confirm(root, "receipt.json", receipt)
    return receipt


if __name__ == "__main__":
    raise SystemExit(instance.cli(plan, apply))
