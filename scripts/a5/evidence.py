"""Installazione riprendibile dei profili di sola lettura dopo le migrazioni A2."""
import json
import os
import re
import ssl
import subprocess

from scripts.a5.machine import require, seed
from tools.module_release import contract, instance
from tools.module_release.pg_capacity import CONNECTIONS
from tools.site_profile import d213, evidence, foundation


def prepare(host, batch):
    for role, reader in batch["readers"].items():
        uid = reader["uid"]
        for suffix in ("", "-tokens", "-db"):
            path = host.root/(role+suffix)
            path.mkdir(mode=0o750, exist_ok=True)
            require(path.is_dir() and not path.is_symlink() and path.stat().st_uid == 0, "Directory lettore")
            os.chown(path, 0, uid)
            path.chmod(0o750)
        folder = host.root/role
        host.issue(folder, uid, role)
        raw = (host.draft/(role+".properties")).read_bytes()
        require(d213.sha(raw) == reader["propertiesSha256"], "Proprietà lettore")
        foundation.put(folder/"application.properties", raw, uid)
        foundation.put(folder/"owner", (host.root/(reader["module"]+"-owner")).read_bytes(), uid)
        foundation.key(host.root/(role+"-db")/"spring.datasource.password", uid)


def binding(batch, module):
    rec = batch["receipts"][module]
    peer = batch["instanceReceipt"]
    require(rec["status"] == "CREATED" and rec["module"] == module and rec["system"] == peer["system"]
            and rec["postgresCid"] == peer["postgresCid"] and rec["instanceSha256"] == peer["planSha256"]
            and re.fullmatch(contract.SHA, rec["planSha256"])
            and re.fullmatch("[a-z_][a-z0-9_]{0,62}", rec["database"])
            and all(re.fullmatch("[1-9][0-9]*", str(rec[k])) for k in ("databaseOid", "roleOid")),
            "Ricevuta banca lettore")
    spec = evidence.PROFILES[module+"-acquisition-reader"]
    return spec.database_user, "ouf-reader/"+contract.digest(rec), d213.MODULES[module][2], spec.tables


def predicate(batch, module):
    """Same assertion at provisioning and commissioning. Never exempt a role by name alone."""
    user, marker, schema, tables = binding(batch, module)
    return f"""EXISTS (SELECT FROM pg_roles u WHERE u.rolname='{user}'
 AND shobj_description(u.oid,'pg_authid')='{marker}' AND u.rolcanlogin AND NOT u.rolsuper
 AND NOT u.rolcreaterole AND NOT u.rolcreatedb AND NOT u.rolinherit AND NOT u.rolreplication
 AND u.rolconnlimit={CONNECTIONS[user]} AND NOT u.rolbypassrls AND u.rolconfig @> ARRAY['default_transaction_read_only=on']
 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE u.oid IN (member,roleid))
 AND has_database_privilege(u.oid,current_database(),'CONNECT')
 AND NOT has_database_privilege(u.oid,current_database(),'CREATE,TEMP')
 AND has_schema_privilege(u.oid,'{schema}','USAGE')
 AND NOT EXISTS (SELECT FROM pg_namespace n WHERE nspname !~ '^pg_' AND has_schema_privilege(u.oid,n.oid,'CREATE'))
 AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
   WHERE n.nspname !~ '^pg_' AND n.nspname<>'information_schema' AND c.relkind IN ('r','p','v','m','f')
   AND (has_table_privilege(u.oid,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,SELECT WITH GRANT OPTION')
     OR has_any_column_privilege(u.oid,c.oid,'INSERT,UPDATE,REFERENCES')
     OR has_any_column_privilege(u.oid,c.oid,'SELECT') IS DISTINCT FROM
       (n.nspname='{schema}' AND c.relname IN {tables})
       -- An extension (PostGIS) publishes its own catalogues to everyone. They hold no installation data.
       AND NOT (n.nspname<>'{schema}' AND EXISTS (SELECT FROM pg_depend d WHERE d.classid='pg_class'::regclass
         AND d.objid=c.oid AND d.objsubid=0 AND d.deptype='e' AND d.refclassid='pg_extension'::regclass))))
 AND (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='{schema}' AND c.relname IN {tables} AND has_table_privilege(u.oid,c.oid,'SELECT'))={len(tables)})"""


def grants(batch, module, password):
    user, marker, schema, tables = binding(batch, module)
    rec = batch["receipts"][module]
    db = rec["database"]
    require(re.fullmatch("[a-f0-9]{64}", password), "Materiale lettore")
    return rf"""BEGIN;
SET LOCAL search_path=pg_catalog;
SET LOCAL lock_timeout='3s';
SELECT 1 / count(*) AS bound FROM pg_database WHERE datname=current_database() AND datname='{db}'
 AND oid={rec["databaseOid"]} AND datdba={rec["roleOid"]}
 AND shobj_description(datdba,'pg_authid')='module-bootstrap/{rec["planSha256"]}' \gset
SELECT NOT EXISTS(SELECT FROM pg_roles WHERE rolname='{user}') AS fresh \gset
\if :fresh
CREATE ROLE {user} NOLOGIN NOINHERIT CONNECTION LIMIT {CONNECTIONS[user]};
COMMENT ON ROLE {user} IS '{marker}';
ALTER ROLE {user} SET default_transaction_read_only=on;
ALTER ROLE {user} LOGIN PASSWORD '{password}';
GRANT CONNECT ON DATABASE {db} TO {user};
GRANT USAGE ON SCHEMA {schema} TO {user};
GRANT SELECT ON {','.join(schema+'.'+t for t in tables)} TO {user};
\endif
SELECT 1 / count(*) FROM pg_roles WHERE rolname='{user}' AND {predicate(batch,module)};
COMMIT;"""


def readonly(mounts, row):
    bindings = [m for m in mounts if (m["Type"], m["Destination"]) != ("tmpfs", "/tmp")]
    return (len(bindings) == len(row["mounts"])
            and all(m["Type"] == "bind" and m["RW"] is False for m in bindings)
            and {m["Source"]: m["Destination"] for m in bindings} == row["mounts"])


def verify(host, batch, receipts):
    require(set(receipts) == batch["readers"].keys() == evidence.PROFILES.keys(), "Inventario lettori")
    for role, row in batch["readers"].items():
        cid = receipts[role]["cid"]
        require(receipts[role]["profile"] == contract.digest(row) and
                host.docker("inspect", "-f", "{{.Id}}", row["container"]) == cid, "Identità lettore "+role)
        actual = json.loads(host.docker("inspect", "-f", "{{json .Mounts}}", cid))
        require(readonly(actual, row), "Montaggi lettore "+role)


def gateway_context(root):
    ctx = ssl.create_default_context(cafile=root/"ca.pem")
    ctx.load_cert_chain(root/"gateway/gateway.pem", root/"gateway/gateway.key")
    return ctx


def check_reader(row, ctx, observe=None):
    from scripts.a5.endpoints import request
    def probe(path, method="GET"):
        status, body = request(row["ip"], row["port"], path, ctx, row["container"], method)
        if observe:
            observe(body or str(status))
        return status, body
    status, body = probe("/actuator/health/readiness")
    if status != 200 or json.loads(body)["status"] != "UP":
        raise TimeoutError
    require(probe(row["endpoint"], "POST")[0] in (401, 403), "Lettore senza ricevuta "+row["module"])


def start(service, batch, expected):
    host = service.h
    peer = batch["instanceReceipt"]
    cid = peer["postgresCid"]
    require(peer == instance.approved(dict(instanceSha256=peer["planSha256"], journal=peer["journal"]))
            and instance.system_id(peer, cid) == peer["system"], "Istanza lettori")
    from scripts.a5.endpoints import ready
    ctx = gateway_context(host.root)
    receipts = {}
    for role, row in batch["readers"].items():
        module = row["module"]
        leaf = host.root/(role+"-db")/"spring.datasource.password"
        require(not leaf.is_symlink() and leaf.stat().st_uid == 0 and leaf.stat().st_gid == row["uid"]
                and leaf.stat().st_mode & 0o777 == 0o440, "Custodia lettore")
        sql = grants(batch, module, leaf.read_text("ascii"))
        result = subprocess.run([*instance.local(peer, cid), "-d", batch["receipts"][module]["database"]],
                                input=sql.encode(), capture_output=True, timeout=60, env=seed.ENV)
        if result.returncode == 2:
            raise TimeoutError
        require(not result.returncode and result.stdout.strip() == b"1", "Ruolo SQL lettore "+module)
        reader = service.start(role, row["args"], row["image"], expected and expected[role]["cid"])
        receipts[role] = dict(cid=reader, profile=contract.digest(row))
        ready(lambda: check_reader(row, ctx))
    verify(host, batch, receipts)
    return receipts
