"""Approved PostgreSQL provisioning via a local administrative socket.

Use under the installation lock with an administrator-owned journal. No
credential creation or rotation. The new login uses the site's authentication.
"""
import argparse
import json
from pathlib import Path
import subprocess

from .contract import SHA, digest, matches, require
from .operation import confirm, reason, sync_dir


CATALOG = """
BEGIN READ ONLY;
SET LOCAL search_path=pg_catalog;
SELECT json_build_object(
 'system',(SELECT system_identifier::text FROM pg_control_system()),
 'roleOid',r.oid::text, 'databaseOid',d.oid::text, 'owner',d.datdba::text,
 'safe',NOT r.rolsuper AND NOT r.rolcreatedb AND NOT r.rolcreaterole
        AND NOT r.rolreplication AND NOT r.rolbypassrls
        AND NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid=r.oid OR member=r.oid)
        AND shobj_description(r.oid,'pg_authid')=:'marker',
 'open',CASE WHEN d.datallowconn THEN r.rolcanlogin AND NOT EXISTS (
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
ALTER ROLE :"role" LOGIN;
COMMIT;
"""


def client(p, marker):
    def execute(query):
        args = ["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-h", p["socket"], "-p", str(p["port"]),
                "-U", p["admin"], "-d", p["maintenance"], "-v", "role=" + p["role"],
                "-v", "db=" + p["database"], "-v", "marker=" + marker]
        proc = subprocess.run(args, input=query.encode(), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=120)
        require(proc.returncode == 0, "BOOTSTRAP_SQL_FAILED")
        if query == CATALOG:
            return json.loads(proc.stdout)
    return execute


def validate(p):
    require(set(p) == {"admin", "maintenance", "socket", "port", "role", "database", "journal"}
            and all(matches(r"[a-z_][a-z0-9_]{0,62}", p[k]) for k in ("admin", "maintenance", "role", "database"))
            and p["role"] != p["admin"] and p["database"] != p["maintenance"]
            and matches(r"/[a-zA-Z0-9_./-]+", p["socket"]) and ".." not in p["socket"].split("/")
            and type(p["port"]) is int and 0 < p["port"] < 65536
            and Path(p["journal"]).is_absolute() and ".." not in Path(p["journal"]).parts,
            "INVALID_BOOTSTRAP_PROFILE")


def proposal(p, facts):
    require(matches(r"[1-9][0-9]*", facts["system"]), "DATABASE_IDENTITY_REQUIRED")
    return {"operation": "module-database-bootstrap", "profileSha256": digest(p),
            "system": facts["system"], "role": p["role"], "database": p["database"],
            "stepsSha256": digest([ROLE, DATABASE, OPEN])}


def plan(profile, sql=None):
    try:
        validate(profile)
        facts = (sql or client(profile, ""))(CATALOG)
        require(facts["roleOid"] is None and facts["databaseOid"] is None, "BOOTSTRAP_NAME_OCCUPIED")
        body = proposal(profile, facts)
        return {"status": "PLANNED", "planSha256": digest(body), "plan": body}
    except Exception as exc:
        return {"status": "HELD", "reason": reason(exc)}


def apply(profile, stamp, sql=None):
    try:
        validate(profile)
        require(matches(SHA, stamp), "PLAN_DIGEST_REQUIRED")
        sql = sql or client(profile, "module-bootstrap/" + stamp)
        root = Path(profile["journal"]) / ("bootstrap-" + stamp)
        facts = sql(CATALOG)
        body = proposal(profile, facts)
        require(digest(body) == stamp, "PLAN_CHANGED")
        root.mkdir(mode=0o700, exist_ok=True)
        sync_dir(root.parent)
        confirm(root, "plan.json", body)
        for step, query, field in (("role", ROLE, "roleOid"), ("database", DATABASE, "databaseOid"),
                                   ("open", OPEN, "open")):
            intent = step + "-intent.json"
            proof = step + ".json"
            if not (root / intent).exists():
                require(not facts[field] and (step != "role" or facts["databaseOid"] is None),
                        "BOOTSTRAP_NAME_OCCUPIED")
            confirm(root, intent, {"planSha256": stamp})
            if not facts[field]:
                require(not (root / proof).exists(), "BOOTSTRAP_IDENTITY_CHANGED")
                if step != "role":
                    require(not facts["enabled"] and not facts["login"], "BOOTSTRAP_ACL_CHANGED")
                sql(query)
                facts = sql(CATALOG)
            require(facts["system"] == body["system"] and facts["safe"] is True and facts[field]
                    and (step == "role" or facts["owner"] == facts["roleOid"]), "BOOTSTRAP_IDENTITY_CHANGED")
            confirm(root, proof, {field: facts[field]})
            confirm(root, "role.json", {"roleOid": facts["roleOid"]})
        confirm(root, "database.json", {"databaseOid": facts["databaseOid"]})
        receipt = {"status": "CREATED", "planSha256": stamp, "system": facts["system"],
                   "databaseOid": facts["databaseOid"], "roleOid": facts["roleOid"]}
        confirm(root, "receipt.json", receipt)
        return receipt
    except Exception as exc:
        return {"status": "HELD", "reason": reason(exc)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("plan", "apply"))
    parser.add_argument("profile", type=Path)
    parser.add_argument("--approved")
    args = parser.parse_args()
    try:
        profile = json.loads(args.profile.read_bytes())
        result = plan(profile) if args.phase == "plan" else apply(profile, args.approved)
    except Exception as exc:
        result = {"status": "HELD", "reason": reason(exc)}
    print(json.dumps(result, sort_keys=True))
    return int(result["status"] == "HELD")


if __name__ == "__main__":
    raise SystemExit(main())
