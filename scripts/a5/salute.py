"""Ultimo passo A5. Il lettore opera senza accesso al motore o ai ruoli applicativi."""
import ipaddress
import os
from pathlib import Path
import re
import subprocess

from scripts.a5 import lettura, services
from scripts.a5.machine import require, checked_file
from tools.module_release import contract, instance
from tools.platform_restart import profile
from tools.site_health import cli, monitor, owners, site
from tools.site_profile import foundation as base, renewal_state


def grants(batch, module, password, *, strict=False):
    specs = owners.SOURCES[module]
    db, sql = lettura.binding(batch, module, password)
    user = "ouf_salute_"+module
    marker = contract.digest([user, batch["receipts"][module]])
    sql += rf"""SET LOCAL search_path=pg_catalog;
SELECT NOT EXISTS(SELECT FROM pg_roles WHERE rolname='{user}') AS fresh \gset
\if :fresh
CREATE ROLE {user} NOLOGIN NOINHERIT CONNECTION LIMIT 1;
COMMENT ON ROLE {user} IS '{marker}';
\endif
SELECT 1 / count(*) FROM pg_roles WHERE rolname='{user}'
 AND shobj_description(oid,'pg_authid')='{marker}' AND NOT rolsuper AND NOT rolcreaterole
 AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls AND NOT rolinherit
 AND rolconnlimit=1 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=pg_roles.oid);
ALTER ROLE {user} SET default_transaction_read_only=on;
ALTER ROLE {user} LOGIN PASSWORD '{password}';
GRANT CONNECT ON DATABASE "{db}" TO {user};
"""
    for spec in {v["table"]:v for v in specs.values()}.values():
        table = spec["table"]
        schema = table.split(".")[0]
        columns = ",".join(owners.shape(spec))
        # La migrazione può non aver creato la proiezione. In tal caso la
        # sonda ne riporta l'assenza, senza concedere letture alternative.
        sql += rf"""SELECT to_regnamespace('{schema}') IS NOT NULL AS present \gset
\if :present
GRANT USAGE ON SCHEMA {schema} TO {user};
SELECT {owners.compatible(spec)} AS compatible \gset
\if :compatible
GRANT SELECT ({columns}) ON {table} TO {user};
\endif
\endif
"""
    # Il modulo possiede la vista e legge solo con i propri privilegi.
    # Lo schema e il sigillo restano sotto un ruolo separato senza accesso.
    view = owners.projection(module)
    role = batch["receipts"][module]["roleOid"]
    sql += rf"""SELECT NOT EXISTS(SELECT FROM pg_roles WHERE rolname='{user}_owner') AS new_owner \gset
\if :new_owner
CREATE ROLE {user}_owner NOLOGIN NOINHERIT;
COMMENT ON ROLE {user}_owner IS '{marker}';
CREATE SCHEMA ouf_health AUTHORIZATION {user}_owner;
\endif
SELECT 1 / count(*) FROM pg_namespace n JOIN pg_roles o ON o.oid=n.nspowner
 WHERE n.nspname='ouf_health' AND o.rolname='{user}_owner'
 AND shobj_description(o.oid,'pg_authid')='{marker}';
REVOKE ALL ON SCHEMA ouf_health FROM PUBLIC;
GRANT USAGE ON SCHEMA ouf_health TO {user};
SELECT format('GRANT USAGE,CREATE ON SCHEMA ouf_health TO %I',rolname)
 FROM pg_roles WHERE oid={role} \gexec
SELECT format('SET LOCAL ROLE %I',rolname) FROM pg_roles WHERE oid={role} \gexec
{owners.view_sql(module, strict=strict)}
REVOKE ALL ON {view} FROM PUBLIC;
GRANT SELECT (code,affected,oldest) ON {view} TO {user};
GRANT EXECUTE ON FUNCTION {owners.FUNCTION} TO {user};
RESET ROLE;
SELECT format('REVOKE ALL ON SCHEMA ouf_health FROM %I',rolname)
 FROM pg_roles WHERE oid={role} \gexec
SELECT format('COMMENT ON SCHEMA ouf_health IS %L',{owners.seal(module)}) \gexec
SELECT 1 / ({owners.verified(module, role)})::int;
"""
    return db, user, sql+"COMMIT;"


def readers(root, batch, folder):
    peer = batch["instanceReceipt"]
    require(peer == instance.approved(dict(instanceSha256=peer["planSha256"], journal=peer["journal"]))
            and instance.system_id(peer, peer["postgresCid"]) == peer["system"], "Istanza salute diversa")
    addr = lettura.address(batch)
    ca = root/"ca.pem"
    profile.custody(ca)
    lines, statements = [], []
    for module in owners.MODULES:
        path = folder/(module+".key")
        password = base.key(path).decode("ascii")
        checked_file(path, mode=0o600)
        db, user, statement = grants(batch, module, password)
        statements.append((module, db, statement))
        lines.append(f"[{user}]\nhost={peer['container']}\nhostaddr={addr}\nuser={user}\n"
                     f"dbname={db}\npassword={password}\nsslmode=verify-full\nsslrootcert={ca}\n"
                     "connect_timeout=3\noptions=-c default_transaction_read_only=on\n")
    path = folder/"pg_service.conf"
    raw = "".join(lines).encode()
    previous = None
    if os.path.lexists(path):
        pin = checked_file(path, mode=0o600)
        previous = path.read_bytes()
        if previous != raw:
            # Only the single address shared by every section may have changed.
            addresses = set(re.findall(rb"(?m)^hostaddr=([0-9.]+)$", previous))
            require(len(addresses) == 1, "Indirizzi dei lettori discordanti")
            old = addresses.pop()
            require(ipaddress.IPv4Address(old.decode()) in ipaddress.IPv4Network(peer["subnet"])
                    and previous.replace(b"\nhostaddr="+old+b"\n", f"\nhostaddr={addr}\n".encode()) == raw,
                    "Configurazione dei lettori diversa")
    for module, db, statement in statements:
        lettura.execute(peer, module, db, statement)
    if previous is not None and previous != raw:
        require(checked_file(path, mode=0o600) == pin, "File dei lettori cambiato durante la preparazione")
        renewal_state.save_bytes(path, raw, reader_gid=None)
    else:
        base.put(path, raw)
    checked_file(path, mode=0o600)


def governed(cfg):
    return {k:v for k,v in cfg.items() if k != "smtp"}


def receipt(cfg):
    return contract.digest(governed(cfg))


def configure(root, code, backup, *, smtp=None):
    cfg = dict(cli.template(root), backup=backup)
    candidates = [p for p in ("/var/lib/docker", "/var/lib/containerd", backup.get("directory")) if p]
    # Keep monitoring a volume even when it is missing during a later install.
    if os.path.lexists(cli.CONFIG):
        checked_file(cli.CONFIG, mode=0o600)
        installed = site.load(cli.CONFIG)
        volumes = installed["volumes"]
        require(volumes == [p for p in candidates if p in volumes], "Volumi salute diversi")
        cfg["volumes"] = volumes
        require(governed(installed) == cfg, "Configurazione salute diversa")
    else:
        cfg["volumes"] = [p for p in candidates if Path(p).is_dir()]
    batch = site.pinned(root/"servizi/live/d213.json", cfg["batchSha256"])
    require(Path(batch["transport"]["inbox"]).parent == root, "Radice salute diversa")
    folder = cli.CONFIG.parent
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    profile.private_dir(folder)
    readers(root, batch, folder)
    if not os.path.lexists(cli.CONFIG):
        if smtp:
            monitor.validate_mail(smtp)
            if smtp.get("user"):
                monitor.password(smtp["passwordFile"])
        base.put(cli.CONFIG, profile.canonical(dict(cfg, smtp=smtp) if smtp else cfg))
    require(governed(site.load(cli.CONFIG)) == cfg, "Configurazione salute diversa")
    checked_file(cli.CONFIG, mode=0o600)
    command = services.recovery.COMMANDS/"ouf-salute"
    script = code/"scripts/ouf-salute"
    profile.custody(script)
    base.put(command, f'#!/bin/sh\nexec /usr/bin/python3 -I -B "{script}" "$@"\n'.encode(), mode=0o755)
    checked_file(command, mode=0o755)
    return command


def install(host):
    from scripts.a5 import ripristina as backup
    batch = services.load(host.live/"d213.json")
    require(contract.digest(batch) == host.state["done"]["apertura"], "Distinta di apertura cambiata")
    key = host.cfg.get("backupRecipient", "")
    if not key:
        spec = dict(disabled="chiave pubblica assente")
        services.install_units({Path("/usr/local/sbin/ouf-copia"): backup.launcher(backup.SCRIPT)})
    else:
        # Con runner registrato il profilo viene installato da destinazione dopo prepara.
        if host.local:
            subprocess.run(["/usr/bin/age", "-r", key], input=b"", check=True,
                           capture_output=True, timeout=10)
            backup.install_profile(host.c["generation"], key, host.cfg.get("backupNightly", False))
        spec = dict(directory=str(backup.ROOT))
        if not host.cfg.get("backupNightly"):
            spec["nightly"] = False
    configure(host.root, services.REPO, spec, smtp=host.cfg.get("smtp"))
    files = ("ouf-salute.service", "ouf-salute.timer")
    services.install_units({services.UNITS/name:(services.REPO/"ops/systemd"/name).read_bytes()
                            for name in files})
    services.enabled("ouf-salute.timer")
    services.run("systemctl", "start", "ouf-salute.service", wait=True)
    return receipt(site.load(cli.CONFIG))
