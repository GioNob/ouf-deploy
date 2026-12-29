"""Managed Keycloak on the fresh, receipted D-213 PostgreSQL cluster."""
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import stat
import subprocess

from tools.module_release import bootstrap, instance
from tools.module_release.contract import digest, matches, NAME, SHA
from tools.module_release.operation import read
from tools.row_model_profiles import require
from . import foundation

DATABASE, ROLE = "ouf_iam", "ouf_keycloak"


def binding(site, peer, ip):
    pg = site["postgres"]
    require(site["access"]["iamKind"] == "keycloak-ouf" and peer["sourceCid"] is None
            and peer["databaseRoles"]["iam"] == [DATABASE, ROLE]
            and peer["journal"] == str(Path(site["root"])/"journal")
            and peer["dockerSocket"] == site["dockerSocket"]
            and all(pg[k] == peer[k] for k in pg)
            and peer.get("databaseClients", {}).get("iam", ip) == ip
            and IPv4Address(ip) in IPv4Network(pg["subnet"]), "Istanza IAM discordante")
    profile = dict(module="iam", database=DATABASE, role=ROLE, ip=ip, source=None,
                   journal=peer["journal"], instanceSha256=peer["planSha256"])
    bootstrap.validate_profile(profile)
    require(instance.approved(profile) == peer, "Ricevuta PostgreSQL IAM diversa")
    body = bootstrap.proposal(profile, peer)
    return profile, body, Path(peer["journal"])/("bootstrap-"+digest(body))


def arguments(site, ip, image, config, realm):
    pg, host, port = site["postgres"], site["iamHost"], site["iamPort"]
    uid = site["access"]["certificates"]["iam"]["uid"]
    url = ("jdbc:postgresql://"+pg["container"]+":5432/"+DATABASE+
           "?sslmode=verify-full&sslrootcert=/lab/ca.pem")
    return ["--network", pg["network"], "--ip", ip, "--network-alias", host,
            *foundation.protections.cli("iam", site["recovery"]["iam"] << 20), "--group-add", str(uid),
            *foundation.mount(Path(site["root"])/"iam", "/lab"),
            *foundation.mount(config, "/opt/keycloak/conf/keycloak.conf"),
            *foundation.mount(realm, "/opt/keycloak/data/import/"+site["realm"]+"-realm.json"),
            image, "start", "--db=postgres", "--db-url="+url, "--db-username="+ROLE,
            "--db-pool-initial-size=1", "--db-pool-min-size=1", "--db-pool-max-size=10",
            "--cache=local", "--import-realm", "--hostname", f"https://{host}"+("" if port == 443 else f":{port}"),
            "--http-host="+ip, "--https-port="+str(port), "--https-certificate-file=/lab/iam.pem",
            "--https-certificate-key-file=/lab/iam.key", "--http-enabled=false"]


def prepare(site, peer, work, ip, image, admin, doc):
    profile, body, journal = binding(site, peer, ip)
    # The approved instance names the pair. The existing bootstrap journal
    # reconciles each DDL and OID, including a lost reply before receipt.json.
    uid = site["access"]["certificates"]["iam"]["uid"]
    master = Path(site["root"])/"clients/master"
    require(matches(NAME, admin) and not master.is_symlink(), "Amministratore IAM")
    password = master.read_text("ascii")
    require(matches(SHA, password), "Custodia amministratore IAM")
    config, realm = work/"keycloak.conf", work/"realm.json"
    if os.path.lexists(config) or os.path.lexists(work/"issuer.pem"):
        require((journal/"receipt.json").is_file(), "Ripristinare la ricevuta della banca IAM")
    foundation.expect(bootstrap.apply(profile, digest(body)), "CREATED")
    # Both secrets are hex. No property expansion, shell, Docker Env or CLI secret.
    foundation.put(config, ("db-password="+instance.password(journal)+"\nbootstrap-admin-username="+admin+
                            "\nbootstrap-admin-password="+password+"\n").encode("ascii"), uid)
    foundation.put(realm, json.dumps(doc, sort_keys=True, separators=(",", ":")).encode(), uid)
    for path in (config, realm):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                (os.name != "posix" or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (0, uid, 0o440)),
                "Custodia configurazione IAM")
    # Only the name is needed by collaudo. Never pass this file to Docker.
    foundation.put(work/"iam.env", ("KC_BOOTSTRAP_ADMIN_USERNAME="+admin+"\n").encode("ascii"))
    return arguments(site, ip, image, config, realm)


# Run only over the local peer socket. No credentials, names of users or
# signing material are selected. Check both directions of database isolation.
CHECK = """
BEGIN READ ONLY;
SET LOCAL search_path=pg_catalog;
SELECT d.oid=:'oid' AND r.oid=:'rid' AND d.datdba=r.oid AND r.rolcanlogin
 AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
 AND NOT EXISTS (SELECT FROM pg_auth_members WHERE roleid=r.oid OR member=r.oid)
 AND shobj_description(r.oid,'pg_authid')=:'marker'
 AND (SELECT system_identifier::text FROM pg_control_system())=:'system'
 AND NOT EXISTS (SELECT FROM pg_database x WHERE x.oid<>d.oid
                 AND has_database_privilege(r.oid,x.oid,'CONNECT'))
 AND NOT EXISTS (SELECT FROM pg_roles x WHERE x.oid<>r.oid AND NOT x.rolsuper AND x.rolcanlogin
                 AND has_database_privilege(x.oid,d.oid,'CONNECT'))
 AND EXISTS (SELECT FROM public.realm WHERE name=:'realm')
 AND EXISTS (SELECT FROM pg_stat_activity a JOIN pg_stat_ssl s USING(pid)
             WHERE a.datid=d.oid AND a.usesysid=r.oid AND a.client_addr=:'ip' AND s.ssl)
FROM pg_database d, pg_roles r WHERE d.datname=current_database() AND r.rolname=:'role';
ROLLBACK;
"""


def verify(site, peer):
    root = Path(site["root"])/"journal"
    stamp = peer["planSha256"]
    require(matches(SHA, stamp), "Piano PostgreSQL IAM")
    pin = read(root/("instance-"+stamp), "iam.bootstrap.json")
    require(matches(SHA, pin), "Piano banca IAM")
    receipt = read(root/("bootstrap-"+pin), "receipt.json")
    profile, body, _ = binding(site, peer, receipt["ip"])
    require(pin == digest(body) and receipt == dict(body, planSha256=pin, status="CREATED",
            roleOid=receipt["roleOid"], databaseOid=receipt["databaseOid"])
            and all(re.fullmatch("[1-9][0-9]*", receipt[k]) for k in ("roleOid", "databaseOid")),
            "Ricevuta banca IAM")
    args = instance.local(peer, peer["postgresCid"])+["-d", DATABASE]
    for k, v in dict(oid=receipt["databaseOid"], rid=receipt["roleOid"], role=ROLE, ip=profile["ip"],
                     marker="module-bootstrap/"+pin, system=peer["system"], realm=site["realm"]).items():
        args.extend(["-v", k+"="+v])
    result = subprocess.run(args, input=CHECK.encode(), capture_output=True, timeout=15)
    if result.returncode == 2:
        raise TimeoutError
    require(result.returncode == 0 and result.stdout.strip() == b"t",
            "Verificare banca, privilegi e sessione TLS di Keycloak")
