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
from tools.site_health import cli, owners, site
from tools.site_profile import foundation as base, renewal_state


def grants(batch, module, password):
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
    # La vista opera come proprietario del modulo, mai come amministratore.
    # Il lettore non ottiene accesso ai checkpoint JSON. Se manca una migrazione
    # la vista espone un codice non ammesso, mai un falso rientro.
    view = owners.projection(module)
    sql += rf"""SELECT format('SET LOCAL ROLE %I',rolname) FROM pg_roles
 WHERE oid={batch["receipts"][module]["roleOid"]} \gexec
DO $health$ BEGIN
 IF to_regnamespace('{view.split(".")[0]}') IS NULL THEN RETURN; END IF;
 BEGIN
  {owners.view_sql(module)};
 EXCEPTION WHEN undefined_table OR undefined_column OR datatype_mismatch THEN
  CREATE OR REPLACE VIEW {view} WITH (security_barrier=true) AS
    SELECT 'INCOMPATIBLE'::text AS code,0::bigint AS affected,now() AS oldest;
 END;
 REVOKE ALL ON {view} FROM PUBLIC;
 GRANT SELECT (code,affected,oldest) ON {view} TO {user};
END $health$;
RESET ROLE;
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


def configure(root, code, backup):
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
        base.put(cli.CONFIG, profile.canonical(cfg))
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
    else:
        # Con runner registrato programma destinazione.install_backup dopo prepara.
        # Il monitor verifica i timer a ogni lettura, anche dopo la consegna.
        if host.local:
            cfg = backup.automatic(host.c["generation"], key)
            subprocess.run(["/usr/bin/age", "-r", key], input=b"", check=True,
                           capture_output=True, timeout=10)
            backup.schedule(cfg)
        spec = dict(directory=str(backup.ROOT))
    configure(host.root, services.REPO, spec)
    files = ("ouf-salute.service", "ouf-salute.timer")
    services.install_units({services.UNITS/name:(services.REPO/"ops/systemd"/name).read_bytes()
                            for name in files})
    services.enabled("ouf-salute.timer")
    services.run("systemctl", "start", "ouf-salute.service", wait=True)
    return receipt(site.load(cli.CONFIG))
