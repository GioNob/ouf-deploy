"""Lettura temporanea della generazione D-213 locale. Solo dopo il bootstrap."""
from contextlib import contextmanager
import ipaddress
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile

from scripts.a5.machine import require, seed
from tools.module_release import contract, instance
from tools.site_profile import ontopia, ontopia_check


VOLATILE = Path("/run")


def projection(module):
    if module == "semantic":
        return "ouf_sem", sorted(set(re.findall(r"ouf_sem\.([a-z0-9_]+)", ontopia_check.HEAD)))
    require(module == "onboarding", "Lettore non previsto")
    return "ouf_authorization", ("bootstrap_latch superadmin_binding capability_descriptor_registry "
            "policy_bundle active_policy_bundle role_catalogue policy_draft permission_proposal").split()


def reader_name(module, receipt):
    return "ouf_read_" + contract.digest([module, receipt])[:32]


def binding(batch, module, password):
    receipt = batch["receipts"][module]
    peer = batch["instanceReceipt"]
    db = receipt["database"]
    require(receipt["status"] == "CREATED" and receipt["postgresCid"] == peer["postgresCid"]
            and receipt["system"] == peer["system"] and receipt["module"] == module
            and receipt["instanceSha256"] == peer["planSha256"]
            and re.fullmatch(contract.SHA, receipt["planSha256"])
            and all(re.fullmatch("[1-9][0-9]*", str(receipt[k])) for k in ("databaseOid", "roleOid"))
            and re.fullmatch("[a-z_][a-z0-9_]{0,62}", db)
            and (password is None or re.fullmatch("[a-f0-9]{64}", password)), "Destinazione lettore non valida")
    # A previous interrupted reader may exist. Never adopt another role.
    sql = rf"""BEGIN;
SELECT 1 / count(*) FROM pg_database WHERE datname=current_database() AND datname='{db}'
 AND oid={receipt["databaseOid"]} AND datdba={receipt["roleOid"]}
 AND shobj_description(datdba,'pg_authid')='module-bootstrap/{receipt["planSha256"]}';
"""
    return db, sql


def grants(batch, module, password):
    db, sql = binding(batch, module, password)
    receipt = batch["receipts"][module]
    marker = contract.digest([module, receipt])
    user = reader_name(module, receipt)
    schema, tables = projection(module)
    if password is None:
        return db, user, sql+rf"""SELECT EXISTS(SELECT FROM pg_roles WHERE rolname='{user}'
 AND shobj_description(oid,'pg_authid')='{marker}') AS ours \gset
\if :ours
ALTER ROLE {user} NOLOGIN PASSWORD NULL;
REVOKE CONNECT ON DATABASE {db} FROM {user};
REVOKE SELECT ON {','.join(schema+'.'+t for t in tables)} FROM {user};
REVOKE USAGE ON SCHEMA {schema} FROM {user};
\endif
COMMIT;"""
    sql += rf"""SELECT NOT EXISTS(SELECT FROM pg_roles WHERE rolname='{user}') AS fresh \gset
\if :fresh
CREATE ROLE {user} NOLOGIN NOINHERIT;
COMMENT ON ROLE {user} IS '{marker}';
\endif
SELECT 1 / count(*) FROM pg_roles WHERE rolname='{user}'
 AND shobj_description(oid,'pg_authid')='{marker}' AND NOT rolsuper AND NOT rolcreaterole
 AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls AND NOT rolinherit
 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=pg_roles.oid);
SELECT format('ALTER ROLE {user} LOGIN PASSWORD %L VALID UNTIL %L',
 '{password}', now()+interval '30 minutes') \gexec
GRANT CONNECT ON DATABASE {db} TO {user};
GRANT USAGE ON SCHEMA {schema} TO {user};
GRANT SELECT ON {','.join(schema+'.'+t for t in tables)} TO {user};
COMMIT;"""
    return db, user, sql


def execute(peer, module, db, statement):
    result = subprocess.run([*instance.local(peer, peer["postgresCid"]), "-d", db], input=statement.encode(),
                            capture_output=True, timeout=60, env=seed.ENV)
    if result.returncode == 2 or b"starting up" in result.stderr:
        raise TimeoutError
    require(not result.returncode, "Verificare i permessi del lettore "+module)


def revoke(batch, module):
    peer = batch["instanceReceipt"]
    cid = peer["postgresCid"]
    require(peer == instance.approved(dict(instanceSha256=peer["planSha256"], journal=peer["journal"]))
            and instance.system_id(peer, cid) == peer["system"], "Istanza lettore diversa")
    db, _, sql = grants(batch, module, None)
    execute(peer, module, db, sql)


def address(batch):
    peer = batch["instanceReceipt"]
    cid = peer["postgresCid"]
    network = instance.Docker(peer).inspect(cid)
    endpoint = network["NetworkSettings"]["Networks"][peer["network"]]
    addr = ipaddress.IPv4Address(endpoint["IPAddress"])
    require(network["Id"] == cid and endpoint["NetworkID"] == peer["networkId"]
            and addr in ipaddress.IPv4Network(peer["subnet"])
            and re.fullmatch(contract.NAME, peer["container"]), "Rete del lettore diversa")
    return addr


@contextmanager
def service(root, batch, module, name, *, scratch=None):
    require(re.fullmatch("[a-zA-Z0-9_-]{1,63}", name), "Nome lettore non valido")
    peer = batch["instanceReceipt"]
    revoke(batch, module)
    ca = root/"ca.pem"
    require(ontopia.file_hash(ca) == ontopia.file_hash(root/"inbox/ca.pem"), "CA del lettore diversa")
    addr = address(batch)
    password = secrets.token_hex(32)
    db, user, sql = grants(batch, module, password)

    with tempfile.TemporaryDirectory(dir=scratch or VOLATILE) as directory, \
            tempfile.NamedTemporaryFile(dir=directory, mode="w") as cfg:
        cfg.write(f"[{name}]\nhost={peer['container']}\nhostaddr={addr}\nuser={user}\n"
                  f"dbname={db}\npassword={password}\nsslmode=verify-full\nsslrootcert={ca}\n"
                  "connect_timeout=5\noptions=-c default_transaction_read_only=on\n")
        cfg.flush()
        previous = os.environ.get("PGSERVICEFILE")
        try:
            execute(peer, module, db, sql)
            os.environ["PGSERVICEFILE"] = cfg.name
            yield
        finally:
            if previous is None:
                os.environ.pop("PGSERVICEFILE", None)
            else:
                os.environ["PGSERVICEFILE"] = previous
            revoke(batch, module)
