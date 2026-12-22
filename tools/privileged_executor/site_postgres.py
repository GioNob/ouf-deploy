"""Step 12. One reviewed effect at a time on the database host."""
from base64 import b64encode
from datetime import datetime, timezone
import hashlib
import hmac
from ipaddress import ip_address, ip_network
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

if __name__ != "a2_site_postgres":
    from . import site_pki as pki

networks, promotion, bootstrap = pki.networks, pki.promotion, pki.bootstrap
require, canonical, digest = pki.require, pki.canonical, pki.digest
matches = promotion.matches
OP = "site-postgresql"
REVIEW_CONTRACT = "ouf.site-postgresql-review.v1"
SCOPE = "POSTGRES_SCOPE"
DRIFT = "POSTGRES_PLAN_DRIFT"
CUSTODY = "POSTGRES_CUSTODY"
REVIEW = "POSTGRES_REVIEW_REQUIRED"
RECONCILE = "POSTGRES_RECONCILIATION_REQUIRED"
SQL = "POSTGRES_SQL_UNPROVEN"
TLS = "POSTGRES_TLS_UNPROVEN"
DB = "$.storage.databases.*."
SCHEMAS = {"udp": "ouf_udp", "semantic": "ouf_sem", "onboarding": "ouf_onboarding",
           "ingestion": "ouf_ingestion", "mcp": "ouf_mcp"}
EXTENSIONS = {"udp": {"postgis", "pgcrypto"}, "semantic": {"pg_trgm", "pgcrypto"}}
ROLES = ("ownerRole", "migrationRole", "appRole")
LOGINS = {"migrationRole": "migrationSecretRef", "appRole": "secretRef"}


def database_consumers(site, active, host, policy):
    for instance, mod in sorted(active.items()):
        module = mod["module"]
        if module not in SCHEMAS:
            require("databaseId" not in mod, SCOPE)
            continue
        addresses = [site["networks"][n]["allocations"][instance] for n in mod["networkIds"]]
        yield mod["databaseId"], module, instance, mod["hostId"], addresses

    # C3 declares both objects. Only an explicit local grant may pair a dedicated
    # database with a non-module service, never opt in an unused DB by default.
    reserved = {m.get("databaseId") for m in site["modules"].values()}
    listeners = {m["endpointIds"].get("listen") for m in site["modules"].values()}
    for key, listener in sorted(policy.get("infrastructure", {}).items()):
        require(key in site["storage"]["databases"] and key not in reserved
                and listener in site["pki"]["certificates"] and listener not in listeners, SCOPE)
        row = site["storage"]["databases"][key]
        ep = site["endpoints"][listener]
        source = ep["hostId"]
        address = ip_address(ep["listenAddress"])
        require(row["endpointId"] == policy["endpointId"] and listener != row["endpointId"]
                and policy["schemaCreation"].get(key) == "prepare"
                and re.fullmatch("[a-z_][a-z0-9_]{0,62}", row["schema"])
                and not row["schema"].startswith("pg_") and row["schema"] not in ("information_schema", "public")
                and address.version == 4 and not address.is_unspecified
                and ep["caRef"] == site["pki"]["caRef"]
                and any(n["hostId"] == source and address in ip_network(n["cidr"])
                        for n in site["networks"].values()), SCOPE)
        flow = {"fromHostId": source, "endpointId": row["endpointId"], "protocol": "postgresql"}
        require(source == host or any(n["hostId"] == host and flow in n["flows"]
                                      for n in site["networks"].values()), SCOPE)
        yield key, None, listener, source, [str(address)]


def desired(site, net, host, policy):
    """C2 fixes service inputs. The local mandate associates the cluster and its volume."""
    storage = site["storage"]
    active = {i: m for i, m in site["modules"].items() if m["enabled"]}
    refs = {r.get("secretRef") for r in [*site["iam"]["clients"].values(), *storage["s3"].values()]}
    refs.update(b.get("secretRef") for m in active.values() for b in m["binds"])
    roles, names = set(), set()
    dbs, extensions = {}, set()
    for key, module, instance, source, addresses in database_consumers(site, active, host, policy):
        row = storage["databases"][key]
        ep = site["endpoints"][row["endpointId"]]
        for field in LOGINS.values():
            require(row[field] not in refs, CUSTODY, DB + field)
            refs.add(row[field])
        if ep["hostId"] != host:
            continue
        require(row["endpointId"] == policy["endpointId"], SCOPE, DB + "endpointId")
        require(module is None or row["schema"] == SCHEMAS[module], SCOPE, DB + "schema")
        for field in (*ROLES, "name"):
            name = row[field]
            seen = names if field == "name" else roles
            require(re.fullmatch("[a-z_][a-z0-9_]{0,62}", name) and not name.startswith("pg_")
                    and name not in seen | {"postgres", "template0", "template1", "public", "none",
                                            "current_user", "session_user", "current_role", "all",
                                            "replication", "sameuser", "samerole", "samegroup"}, SCOPE, DB + field)
            seen.add(name)
        required = EXTENSIONS.get(module, set())
        require(sorted(row["extensions"]) == sorted(required), SCOPE, DB + "extensions")
        extensions.update(required)
        mode = policy["schemaCreation"][key]
        require(mode in ("migration", "prepare"), SCOPE, DB + "schema")
        dbs[key] = {**row, "module": module, "instanceId": instance, "clientHostId": source,
                    "addresses": sorted(addresses), "schemaCreation": mode}
    require(dbs and policy["schemaCreation"].keys() == dbs.keys(), SCOPE)
    key, vol = policy["endpointId"], policy["volumeId"]
    ep, volume = site["endpoints"][key], net["volumes"][vol]
    require(not volume["users"] and volume["uid"] > 0 and volume["gid"] > 0
            and volume["mode"] == 0o700 and storage["volumes"][vol]["hostId"] == host,
            CUSTODY, "$.storage.volumes.*")
    origin = urlsplit(ep["internalOrigin"])
    require(origin.scheme == "postgresql" and origin.hostname == ep["tlsName"]
            and origin.port == ep["listenPort"] and "publicOrigin" not in ep
            and ep["caRef"] == site["pki"]["caRef"]
            and re.fullmatch(r"[a-z0-9.-]+", origin.hostname), TLS, "$.endpoints.*")
    address = ip_address(ep["listenAddress"])
    network, = [name for name in net["networks"] if address in ip_network(net["subnets"][name])]
    gateway = net["networks"][network]["IPAM"]["Config"][0]["Gateway"]
    versions = site["release"]["versions"]
    require(all(re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", versions.get(k, ""))
                for k in extensions | {"postgresql"}) and re.fullmatch(r"17\.[0-9]+", versions["postgresql"])
            and ("postgis" not in extensions or tuple(map(int, versions["postgis"].split("."))) >= (3, 4))
            and re.fullmatch("sha256:[a-f0-9]{64}", versions.get("postgresqlImage", "")),
            "POSTGRES_VERSION", "$.release.versions.*")
    container = policy["container"]
    require(re.fullmatch("[a-z][a-z0-9_.-]{1,62}", container)
            and container not in net["containerNames"].values()
            and all(container not in b[network]["aliases"] for b in net["bindings"].values() if network in b)
            and re.fullmatch(r"/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", policy["mount"])
            and len(policy["mount"]) < 64, SCOPE)
    return {"databases": dict(sorted(dbs.items())), "network": network, "gateway": gateway,
            "volume": storage["volumes"][vol], "endpoint": ep, "version": versions["postgresql"],
            "extensions": {k: versions[k] for k in sorted(extensions)}, "imageId": versions["postgresqlImage"],
            **{k: policy[k] for k in ("container", "mount", "volumeId", "endpointId")}}


def verifier(password):
    """Produce the SCRAM verifier locally. No clear text in SQL, argv or environment."""
    salt = os.urandom(16)
    salted = hashlib.pbkdf2_hmac("sha256", password, salt, 4096)
    stored = hashlib.sha256(hmac.digest(salted, b"Client Key", "sha256")).digest()
    server = hmac.digest(salted, b"Server Key", "sha256")
    return "SCRAM-SHA-256$4096:{}${}:{}".format(*(b64encode(v).decode() for v in (salt, stored, server)))


def role_sql(spec):
    statements = ["BEGIN", "REVOKE ALL ON DATABASE postgres, template1 FROM PUBLIC"]
    for row in spec["databases"].values():
        for field in ROLES:
            statements.append(f'CREATE ROLE "{row[field]}" NOLOGIN NOINHERIT NOSUPERUSER '
                              'NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS')
    return ";\n".join([*statements, "COMMIT;"])


def login_sql(spec, password):
    statements = ["BEGIN", "SET LOCAL log_statement = 'none'", "SET LOCAL log_min_error_statement = 'panic'"]
    for row in spec["databases"].values():
        for field in LOGINS:
            value = verifier(password(row, field))
            statements.append(f"""ALTER ROLE "{row[field]}" LOGIN PASSWORD '{value}'""")
    return ";\n".join([*statements, "COMMIT;"])


def database_sql(row):
    return f"""CREATE DATABASE "{row['name']}" WITH OWNER "{row['ownerRole']}" TEMPLATE template0 ENCODING 'UTF8';"""


def prepare_sql(spec, row):
    name, schema, migrator, app = (row[k] for k in ("name", "schema", "migrationRole", "appRole"))
    statements = ["BEGIN", "SET LOCAL search_path = pg_catalog, public",
                  f'REVOKE ALL ON DATABASE "{name}" FROM PUBLIC', 'REVOKE ALL ON SCHEMA public FROM PUBLIC']
    for ext in sorted(row["extensions"]):
        version = spec["extensions"][ext]
        statements.append(f"""CREATE EXTENSION "{ext}" WITH SCHEMA public VERSION '{version}'""")
    if row["extensions"]:
        statements.append(f'GRANT USAGE ON SCHEMA public TO "{migrator}", "{app}"')
    for role in (migrator, app):
        statements += [f'GRANT CONNECT ON DATABASE "{name}" TO "{role}"',
                       f'ALTER ROLE "{role}" IN DATABASE "{name}" SET search_path = "{schema}", public']
    if row["schemaCreation"] == "migration":
        statements.append(f'GRANT CREATE ON DATABASE "{name}" TO "{migrator}"')
    else:
        statements += [f'CREATE SCHEMA "{schema}" AUTHORIZATION "{migrator}"',
                       f'GRANT USAGE ON SCHEMA "{schema}" TO "{app}"']
    return ";\n".join([*statements, "COMMIT;"])


# All statements below are evaluated by the local bootstrap administrator, except
# client_sql, which is executed once through each actual verify-full connection.
CLUSTER = """
SELECT json_build_object(
 'systemIdentifier',(SELECT system_identifier::text FROM pg_control_system()),
 'version',current_setting('server_version_num')::integer,
 'capacity',json_build_object('maxConnections',current_setting('max_connections')::integer,
                               'maxLocksPerTransaction',current_setting('max_locks_per_transaction')::integer),
 'primary',NOT pg_is_in_recovery() AND current_setting('ssl')='on'
    AND NOT EXISTS (SELECT FROM pg_hba_file_rules WHERE error IS NOT NULL) AND current_user='postgres' AND session_user=current_user,
 'available',(SELECT json_object_agg(name,versions) FROM
    (SELECT name,json_agg(version ORDER BY version) AS versions FROM pg_available_extension_versions
     WHERE name IN ('postgis','pgcrypto','pg_trgm') GROUP BY name) e),
 'roles', (SELECT json_object_agg(rolname,json_build_object(
    'oid',oid::text,'login',rolcanlogin,'safe', NOT (rolsuper OR rolcreatedb OR rolcreaterole OR
    rolreplication OR rolbypassrls OR rolinherit) AND rolvaliduntil IS NULL AND rolconfig IS NULL
    AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)))
    FROM pg_roles r WHERE rolname !~ '^pg_' AND rolname <> 'postgres'),
 'databases',(SELECT json_object_agg(datname,json_build_object(
    'oid',oid::text,'owner',pg_get_userbyid(datdba),'utf8',pg_encoding_to_char(encoding)='UTF8',
    'open',datallowconn AND NOT datistemplate)) FROM pg_database
    WHERE datname NOT IN ('postgres','template0','template1')),
 'maintenanceClosed',NOT EXISTS(SELECT FROM pg_database d, LATERAL
    aclexplode(coalesce(datacl,acldefault('d',datdba))) a
    WHERE datname IN ('postgres','template1') AND a.grantee<>datdba));
"""


def catalog_sql(row):
    return f"""
SELECT json_build_object(
 'oid',d.oid::text, 'owner',pg_get_userbyid(d.datdba),
 'access',(SELECT json_agg(json_build_array(pg_get_userbyid(grantee),privilege_type,is_grantable))
          FROM aclexplode(coalesce(datacl,acldefault('d',datdba))) WHERE grantee<>datdba),
 'schemas',(SELECT json_object_agg(nspname,json_build_object(
    'owner',pg_get_userbyid(nspowner),'oid',oid::text,
    'access',(SELECT json_agg(json_build_array(pg_get_userbyid(grantee),privilege_type,is_grantable))
        FROM aclexplode(coalesce(nspacl,acldefault('n',nspowner))) WHERE grantee<>nspowner)))
    FROM pg_namespace WHERE nspname !~ '^pg_' AND nspname<>'information_schema'),
 'extensions',(SELECT json_object_agg(extname,json_build_object(
    'version',extversion,'owner',pg_get_userbyid(extowner),'oid',e.oid::text,'schema',n.nspname))
    FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE extname<>'plpgsql'),
 'settings',(SELECT json_object_agg(pg_get_userbyid(setrole),setconfig)
    FROM pg_db_role_setting WHERE setdatabase=d.oid))
FROM pg_database d WHERE datname=current_database() AND datname='{row["name"]}';
"""


def client_sql(row):
    checks = {"postgis": "public.postgis_lib_version() IS NOT NULL",
              "pgcrypto": "octet_length(public.digest('probe','sha256'))=32",
              "pg_trgm": "public.similarity('probe','probe')=1"}
    usable = " AND ".join(checks[k] for k in sorted(row["extensions"])) or "true"
    return f"""
SELECT json_build_object('role',current_user,'session',session_user,'oid',d.oid::text,
 'tls',(SELECT ssl AND version IN ('TLSv1.2','TLSv1.3') FROM pg_stat_ssl WHERE pid=pg_backend_pid()),
 'create',has_database_privilege(d.oid,'CREATE'),'temp',has_database_privilege(d.oid,'TEMP'),
 'publicCreate',has_schema_privilege('public','CREATE'),
 'schemaCreate',coalesce(has_schema_privilege(to_regnamespace('{row["schema"]}'),'CREATE'),false),
 'schemaUsage',coalesce(has_schema_privilege(to_regnamespace('{row["schema"]}'),'USAGE'),false),
 'extensions',{usable})
FROM pg_database d WHERE datname=current_database();
"""


def validate_catalog(spec, row, db, raw):
    migrator, app = row["migrationRole"], row["appRole"]
    prepared = row["schemaCreation"] == "prepare"
    access = [[migrator, "CONNECT", False], [app, "CONNECT", False]]
    if not prepared:
        access.append([migrator, "CREATE", False])
    matches(sorted(raw["access"] or []), sorted(access), SQL)
    schemas = raw["schemas"]
    require(set(schemas) == ({"public", row["schema"]} if prepared else {"public"}), SQL)
    for name, info in schemas.items():
        public = name == "public"
        grants = ([[role, "USAGE", False] for role in (app, migrator)] if row["extensions"] else []
                  ) if public else [[app, "USAGE", False]]
        require(info["owner"] == ("pg_database_owner" if public else migrator), SQL)
        matches(sorted(info["access"] or []), sorted(grants), SQL)
    matches(raw["settings"], {role: [f'search_path={row["schema"]}, public'] for role in (migrator, app)}, SQL)
    require(raw["oid"] == db["oid"] and raw["owner"] == row["ownerRole"], SQL)
    exts = raw["extensions"] or {}
    require(set(exts) == set(row["extensions"]), SQL)
    for name, ext in exts.items():
        require(ext["owner"] == "postgres" and ext["schema"] == "public"
                and ext["version"] == spec["extensions"][name], SQL)
    return {"schema": row["schema"], "schemaCreation": row["schemaCreation"],
            "schemaPresent": prepared, "migrationCreatesSchema": not prepared,
            **({"schemaOid": schemas[row["schema"]]["oid"], "schemaOwner": migrator} if prepared else {}),
            "extensions": exts, "privilegesSha256": digest(raw)}


def verify_client(row, field, db, actual):
    prepared = row["schemaCreation"] == "prepare"
    migration = field == "migrationRole"
    matches(actual, {"role": row[field], "session": row[field], "oid": db["oid"], "tls": True,
                     "temp": False, "publicCreate": False, "extensions": True,
                     "create": migration and not prepared, "schemaCreate": migration and prepared,
                     "schemaUsage": prepared}, TLS)


def actions(spec):
    return ["create", "start", "roles", *("database:" + k for k in spec["databases"]),
            *("prepare:" + k for k in spec["databases"]), "login"]


def completed_status(spec, action):
    """Only the final transition of the host's sequence can publish readbacks."""
    step = action.removeprefix("reconcile:")
    sequence = actions(spec)
    require(step in sequence, RECONCILE)
    return "READY" if step == sequence[-1] else "ISOLATED"


def sql_facts(spec, client, done):
    cluster = client.admin("postgres", CLUSTER)
    require(cluster["primary"] is True and cluster["version"] == 170000 + int(spec["version"][3:])
            and re.fullmatch("[1-9][0-9]+", cluster["systemIdentifier"]), "POSTGRES_VERSION")
    require(all(type(cluster["capacity"][k]) is int and cluster["capacity"][k] > 0
                for k in ("maxConnections", "maxLocksPerTransaction")), SQL)
    for ext, version in spec["extensions"].items():
        require(version in (cluster["available"] or {}).get(ext, []), "POSTGRES_EXTENSION_UNAVAILABLE")
    roles, dbs = cluster["roles"] or {}, cluster["databases"] or {}
    expected = {r[k]: k in LOGINS and "login" in done
                for r in spec["databases"].values() for k in ROLES} if "roles" in done else {}
    require(set(roles) == set(expected) and ("roles" not in done or cluster["maintenanceClosed"] is True), SQL)
    for name, login in expected.items():
        require(roles[name]["safe"] is True and roles[name]["login"] is login, SQL)
    require(set(dbs) == {r["name"] for key, r in spec["databases"].items() if "database:" + key in done}, SQL)
    resources, probes = {}, []
    for key, row in spec["databases"].items():
        if row["name"] not in dbs:
            continue
        db = dbs[row["name"]]
        require(db["owner"] == row["ownerRole"] and db["utf8"] is True and db["open"] is True, SQL)
        fact = resources[key] = {**db, "name": row["name"], "instanceId": row["instanceId"],
                                 "clientHostId": row["clientHostId"], "module": row["module"],
                                 "backupRef": row["backupRef"], **{k: row[k] for k in ROLES}}
        raw = client.admin(row["name"], catalog_sql(row))
        if "prepare:" + key not in done:
            require(raw["owner"] == row["ownerRole"] and raw["oid"] == db["oid"]
                    and raw["extensions"] is None and raw["settings"] is None and set(raw["schemas"]) == {"public"}
                    and raw["schemas"]["public"]["owner"] == "pg_database_owner", SQL)
            fact["initialSha256"] = digest(raw)
            continue
        fact.update(validate_catalog(spec, row, db, raw))
        if "login" in done:
            for field in LOGINS:
                start = time.monotonic_ns()
                verify_client(row, field, db, client.login(row, field, client_sql(row)))
                probes.append({"name": "sql-verify-full", "databaseId": key, "role": field, "status": "VERIFIED",
                               "durationMs": (time.monotonic_ns() - start) // 1_000_000})
    return {"systemIdentifier": cluster["systemIdentifier"], "version": cluster["version"],
            "capacity": cluster["capacity"], "available": cluster["available"],
            "roles": roles, "databases": resources}, probes


def effect_sql(spec, action, client):
    kind, _, key = action.partition(":")
    if action == "roles":
        return client.admin("postgres", role_sql(spec), write=True)
    if action == "login":
        return client.admin("postgres", login_sql(spec, client.password), write=True)
    row = spec["databases"][key]
    if kind == "database":
        return client.admin("postgres", database_sql(row), write=True)
    require(kind == "prepare", SCOPE)
    client.admin(row["name"], prepare_sql(spec, row), write=True)


def passfile(journal, row, field):
    return journal / ("a2-postgresql-" + digest(row[LOGINS[field]]) + ".pass")


def credentials(journal, spec):
    files, seen = {}, set()
    for key, row in spec["databases"].items():
        for field in LOGINS:
            path = passfile(journal, row, field)
            identity = pki.metadata(path, 0o600)
            raw = path.read_bytes()
            ep = spec["endpoint"]
            prefix = f"{ep['tlsName']}:{ep['listenPort']}:{row['name']}:{row[field]}:".encode()
            value = raw.removeprefix(prefix).removesuffix(b"\n")
            require(raw.startswith(prefix) and re.fullmatch(rb"[A-Za-z0-9_-]{24,128}", value)
                    and value not in seen, CUSTODY)
            seen.add(value)
            files[key + ":" + field] = [*identity, path.stat().st_ctime_ns]
    return digest(files)


def run_psql(args, statement, *, write=False):
    # No inherited libpq settings, user startup scripts, shell or diagnostic output.
    result = subprocess.run([*args, "-XAtqw", "-v", "ON_ERROR_STOP=1", "-f", "-"],
                            input=statement.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=45)
    require(result.returncode == 0, SQL)
    if not write:
        try:
            return bootstrap.decode(result.stdout)
        except (ValueError, RecursionError):
            raise bootstrap.Invalid(SQL, "$.storage.databases.*") from None


def connection(spec, row, field, ca, path):
    ep = spec["endpoint"]

    def quote(value):
        return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"

    options = {"host": ep["tlsName"], "hostaddr": ep["listenAddress"], "port": ep["listenPort"],
               "user": row[field], "dbname": row["name"], "passfile": path, "connect_timeout": 5,
               "sslmode": "verify-full", "sslrootcert": ca, "gssencmode": "disable",
               "require_auth": "scram-sha-256", "channel_binding": "require"}
    return " ".join(k + "=" + quote(v) for k, v in options.items())


# Constant program, all site data in positional arguments. No image init hooks or
# wildcard host entries. A partial cluster is never reformatted.
START = """set -eu
umask 077
root=$1
ip=$2
port=$3
shift 3
if [ ! -f "$root/cluster/PG_VERSION" ]; then
    test ! -e "$root/authorized"
    mkdir "$root/cluster"
    initdb -U postgres -D "$root/cluster" --locale=C --encoding=UTF8 --auth-local=peer --auth-host=scram-sha-256 --no-clean
    printf '%s\\n' "$@" > "$root/cluster/pg_hba.conf"
    touch "$root/authorized"
fi
test -f "$root/authorized"
exec postgres -D "$root/cluster" -k "$root" -h "$ip" -p "$port" -c ssl=on \
-c ssl_cert_file="$root.pem" -c ssl_key_file="$root.key" -c ssl_min_protocol_version=TLSv1.2
"""


def hba(spec):
    rows = ["local all postgres peer"]
    for row in spec["databases"].values():
        for field in LOGINS:
            addresses = {spec["gateway"]}
            if field == "appRole" or row["module"] is None:
                addresses.update(row["addresses"])
            rows.extend(f'hostssl "{row["name"]}" "{row[field]}" {addr}/32 scram-sha-256'
                        for addr in sorted(addresses))
    return rows


def frame(spec, pair, network_id):
    root, net, ep = spec["mount"], spec["network"], spec["endpoint"]
    endpoint = {"NetworkID": network_id, "IPAMConfig": {"IPv4Address": ep["listenAddress"]}}
    mounts = [{"Type": "volume", "Source": spec["volumeId"], "Target": root,
               "VolumeOptions": {"NoCopy": True}}]
    for suffix in (".key", ".pem"):
        mounts.append({"Type": "bind", "Source": str(pair / ("server" + suffix)),
                       "Target": root + suffix, "ReadOnly": True})
    volume = spec["volume"]
    return {"Image": spec["imageId"], "User": f"{volume['uid']}:{volume['gid']}",
            "Entrypoint": ["/bin/sh", "-ec"], "Cmd": [START, OP, root, ep["listenAddress"],
                                                       str(ep["listenPort"]), *hba(spec)],
            "HostConfig": {"NetworkMode": net, "Mounts": mounts, "ReadonlyRootfs": True,
                           "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"]},
            "NetworkingConfig": {"EndpointsConfig": {net: endpoint}}}


def engine_facts(adapter, live, spec, request, must_run):
    """Check the exact consumer before projecting the sealed step-10 inventory."""
    name, net = spec["container"], spec["network"]
    docs = [c for c in live["containers"] if c["name"] == name]
    if not docs:
        require(must_run is None, DRIFT)
        return {}
    require(must_run is not None and len(docs) == 1, DRIFT)
    doc, = docs
    cid = doc["id"]
    actual = adapter.engine.inspect(cid)
    cfg, host = actual["Config"], actual["HostConfig"]
    require(actual["Id"] == cid and actual["Name"] == "/" + name and actual["Image"] == spec["imageId"]
            and actual["State"]["Status"] == ("running" if must_run else "created")
            and doc["running"] is must_run and not host["Privileged"] and not host["CapAdd"]
            and not host.get("Binds") and not host.get("VolumesFrom") and not host.get("Devices")
            and not host.get("PortBindings") and not host.get("PidMode") and not host.get("PublishAllPorts")
            and not host.get("NetworkMode", "").startswith("container:"), DRIFT)
    require(not host.get("ExtraHosts") and not host.get("GroupAdd") and not host.get("DeviceRequests")
            and not host.get("Tmpfs") and not host.get("Sysctls") and not host.get("Links")
            and host.get("RestartPolicy", {}).get("Name") not in ("always", "unless-stopped", "on-failure")
            and not host.get("AutoRemove"), DRIFT)
    for key in ("Image", "User", "Entrypoint", "Cmd"):
        matches(cfg[key], request[key], DRIFT)
    for key in ("NetworkMode", "ReadonlyRootfs", "CapDrop", "SecurityOpt"):
        matches(host[key], request["HostConfig"][key], DRIFT)
    # Docker can enumerate mounts in a different order at every inspect.
    records = sorted(actual["Mounts"], key=canonical)
    matches(sorted(doc["mounts"], key=canonical), records, DRIFT)
    mounts = {m["Destination"]: m for m in records}
    requested = request["HostConfig"]["Mounts"]
    require(len(mounts) == len(records) == len(requested)
            and mounts.keys() == {m["Target"] for m in requested}, DRIFT)
    for m in requested:
        got = mounts[m["Target"]]
        require(got["Type"] == m["Type"] and got["RW"] is (m["Type"] == "volume")
                and got["Name" if m["Type"] == "volume" else "Source"] == m["Source"], CUSTODY)
    require(set(doc["networks"]) == {net}, DRIFT)
    endpoint = doc["networks"][net]
    address = spec["endpoint"]["listenAddress"]
    require(endpoint["IPAMConfig"]["IPv4Address"] == address and
            networks.names(endpoint, "Aliases") | networks.names(endpoint, "DNSNames") <= {name, cid[:12]}, DRIFT)
    network = live["networks"][net]
    require(set(actual["NetworkSettings"]["Networks"]) == {net}, DRIFT)
    fresh = actual["NetworkSettings"]["Networks"][net]
    for key in ("NetworkID", "IPAddress", "IPAMConfig", "EndpointID"):
        matches(fresh.get(key), endpoint.get(key), DRIFT)
    for key in ("Aliases", "DNSNames"):
        require(networks.names(fresh, key) == networks.names(endpoint, key), DRIFT)
    if must_run:
        require(endpoint["NetworkID"] == network["Id"] and endpoint["IPAddress"] == address, DRIFT)
        networks.endpoint_facts(doc, endpoint, network["Containers"].pop(cid),
                                ip_network(network["IPAM"]["Config"][0]["Subnet"]))
    else:
        require(not endpoint["IPAddress"] and cid not in network["Containers"], DRIFT)
    live["containers"].remove(doc)
    # Pin all static native settings across the start and restart, excluding virtual MACs.
    config = {k: v for k, v in cfg.items() if k != "MacAddress"}
    def static_host(settings):
        if "Mounts" not in settings:
            return settings
        return dict(settings, Mounts=sorted(settings["Mounts"], key=canonical))

    frame_request = dict(request, HostConfig=static_host(request["HostConfig"]))
    return {"cid": cid, "frameSha256": digest([config, static_host(host), records, frame_request]),
            "imageId": spec["imageId"]}


class Local:
    def __init__(self, journal, spec, policy, adapter, path, pair, book, recheck):
        self.spec, self.journal, self.pair, self.book = spec, journal, pair, book
        self.recheck = recheck
        self.adapter, self.path, self.tools = adapter, path, policy["tools"]
        for tool in self.tools.values():
            binary = Path(tool["path"])
            require(binary.is_absolute() and ".." not in binary.parts, CUSTODY)
            bootstrap.root_tree(binary)
            require(bootstrap.sha(binary.read_bytes()) == tool["sha256"], CUSTODY)
        image = adapter.engine.image_defaults(spec["imageId"])
        require(set(image.get("Volumes") or {}) <= {spec["mount"]} and not image.get("Healthcheck"), SCOPE)
        self.binding = credentials(journal, spec)

    def engine(self, live, done):
        spec = self.spec
        self.request = frame(spec, self.pair, live["networks"][spec["network"]]["Id"])
        running = "start" in done
        facts = engine_facts(self.adapter, live, spec, self.request, running if "create" in done else None)
        self.cid = facts.get("cid")
        root = Path(spec["volume"]["path"])
        if not running:
            require(not any(root.iterdir()), CUSTODY)
        return facts

    def tls(self):
        spec = self.spec
        root = Path(spec["volume"]["path"])
        owner = spec["volume"]["uid"], spec["volume"]["gid"]
        pki.metadata(root / "cluster", 0o700, owner, stat.S_ISDIR)
        pki.metadata(root / "cluster/pg_hba.conf", 0o600, owner)
        require((root / "cluster/pg_hba.conf").read_bytes() == ("\n".join(hba(spec)) + "\n").encode(), DRIFT)
        ep = spec["endpoint"]
        self.book.probes.initial_peer(ep["listenAddress"], ep["listenPort"], ep["tlsName"],
                                      self.pair / "ca.pem", "postgresql", spec["leafSha256"])

    def admin(self, db, statement, *, write=False):
        args = [self.tools["docker"]["path"], "--host", "unix://" + str(self.path), "exec", "-i",
                self.cid, "psql", "-h", self.spec["mount"], "-p", str(self.spec["endpoint"]["listenPort"]),
                "-U", "postgres", "-d", db]
        if write:
            # Building the login transaction reads credentials and derives SCRAM verifiers.
            self.recheck()
        return run_psql(args, statement, write=write)

    def password(self, row, field):
        require(credentials(self.journal, self.spec) == self.binding, CUSTODY)
        return passfile(self.journal, row, field).read_bytes().rstrip(b"\n").rsplit(b":", 1)[1]

    def login(self, row, field, statement):
        conn = connection(self.spec, row, field, self.pair / "ca.pem", passfile(self.journal, row, field))
        return run_psql([self.tools["psql"]["path"], "-d", conn], statement)

    def mutate(self, action):
        api = self.adapter.engine.api
        if action == "create":
            result = api("POST", "/containers/create?name=" + self.spec["container"], self.request)
            require(not result.get("Warnings") and re.fullmatch("[a-f0-9]{64}", result["Id"]), DRIFT)
            return result["Id"]
        if action == "start":
            api("POST", "/containers/" + self.cid + "/start")
        else:
            effect_sql(self.spec, action, self)


def mandate(journal, scope):
    return promotion.record(journal / f"a2-mandate-{digest(scope)}.json", promotion.MANDATE)


def publication(root, journal, policy, issuance):
    installs = [promotion.record(p, CUSTODY) for p in journal.glob("site-pki-*.result.json")]
    installed, = [r for r in installs if r["action"] in ("install", "reconcile-install")
                  and r["status"] == "ISOLATED"]
    require(policy["pkiReceiptSha256"] == digest(installed) and
            installed["mandateSha256"] == digest(issuance), CUSTODY)
    matches(promotion.record(pki.seal_path(root, installed["attempt"]), CUSTODY),
            bootstrap.closure(installed["attempt"], digest(installed)), CUSTODY)
    return installed


def check_address(spec, live):
    address = spec["endpoint"]["listenAddress"]
    for doc in live["containers"]:
        if doc["name"] == spec["container"]:
            continue
        endpoint = doc["networks"].get(spec["network"])
        if endpoint:
            require(spec["container"] not in (networks.names(endpoint, "Aliases") |
                    networks.names(endpoint, "DNSNames")) and
                    (endpoint.get("IPAMConfig") or {}).get("IPv4Address") != address, DRIFT)


def volume_facts(journal, spec, net, adapter, live, proof):
    vol = spec["volumeId"]
    volume = {}
    require(not networks.storage_facts(dict(net, volumes={vol: net["volumes"][vol]}), live, adapter, volume),
            CUSTODY)
    closed = promotion.record(sorted(journal.glob("site-networks-*.result.json"))[-1], DRIFT)
    require(digest(closed) == proof, DRIFT)
    matches(volume, {k: closed["resources"][k] for k in volume}, DRIFT)
    tree = PurePosixPath(spec["volume"]["path"])
    ids = adapter.tree_identities(tree)
    networks.check_mounts(live, adapter, [tree], ids, ids, managed={vol}, denial=CUSTODY)
    return volume


def database_pins(cfg, identity, scope, policy, spec, proof, installed, binding):
    return {**identity, **scope, "step": "12", "seedRef": cfg["seedRef"],
            "configSha256": digest(cfg), "mandateSha256": digest(policy), "desiredSha256": digest(spec),
            "networksReceiptSha256": proof, "pkiReceiptSha256": digest(installed),
            "bindingsSha256": binding}


def project_installed(root, journal, cfg, site, net, issuance, adapter, live, proof, used):
    """Project only a sealed READY cluster, using the same snapshot as step 11."""
    rows = prefix(root, journal)
    require(rows and rows[-1][1] and rows[-1][1]["status"] == "READY", RECONCILE)
    host = cfg["hostId"]
    scope = {"operation": OP, "targetId": host}
    policy = mandate(journal, scope)
    installed = publication(root, journal, policy, issuance)
    require(proof == policy["networksReceiptSha256"] == issuance["networksReceiptSha256"], DRIFT)
    spec = desired(site, net, host, policy)
    key = spec["endpointId"]
    spec.update(installed["resources"]["server:" + key])
    # Replay the sealed credential commitment without reopening SQL passwords.
    pins = database_pins(cfg, promotion.identity(cfg, site, host), scope, policy, spec,
                         proof, installed, rows[-1][1]["bindingsSha256"])
    done, state, recovery, _, last = history(journal, pins, spec, used, rows, None)
    require(done == actions(spec) and not recovery and last["status"] == "READY", RECONCILE)
    check_address(spec, live)
    pair = pki.folder(PurePosixPath(issuance["bindRoot"]) / "pki", "server", key)
    request = frame(spec, pair, live["networks"][spec["network"]]["Id"])
    engine = engine_facts(adapter, live, spec, request, True)
    matches(engine, state["engine"], DRIFT)
    if rows[0][2]:
        require(rows[0][2] == engine["cid"], DRIFT)
    volume_facts(journal, spec, net, adapter, live, proof)


def foundation(inst, cfg, source, args, book, done):
    """Replay 09, then 10 and the installed publication of 11. Full client TLS follows startup."""
    host = cfg["hostId"]
    require(args.operation == OP and args.target_id == host and args.mode in ("plan", "apply")
            and promotion.RESERVED[OP] == ("12", "database", ("networks", "pki"), ("plan", "apply")), SCOPE)
    prior = SimpleNamespace(**{**vars(args), "operation": networks.OP, "mode": "plan"})
    journal, site, ci, path, pins, used, observers = networks.authorize(inst, cfg, source, prior)
    net, certs = pki.desired(site, ci, host)
    networks.bind_observers(net, observers)
    scope = {"operation": OP, "targetId": host}
    policy = mandate(journal, scope)
    identity = promotion.identity(cfg, site, host)
    grant = mandate(journal, dict(scope, operation=networks.OP))
    require(digest(grant) == pins["mandateSha256"], DRIFT)
    expected = {"contract": "ouf.a2-capability-mandate.v1", "decision": "APPROVED",
                **identity, **scope, "seedReceiptSha256": grant["seedReceiptSha256"], "phase": "apply",
                **{k: policy[k] for k in ("validFrom", "validUntil", "networksReceiptSha256",
                                          "pkiReceiptSha256", "endpointId", "volumeId", "container",
                                          "mount", "schemaCreation", "tools")}}
    if "infrastructure" in policy:
        expected["infrastructure"] = policy["infrastructure"]
    matches(policy, expected, promotion.MANDATE)
    require(set(policy["tools"]) == {"docker", "psql"} and all(
        set(t) == {"path", "sha256"} and re.fullmatch("[a-f0-9]{64}", t["sha256"])
        for t in policy["tools"].values()), CUSTODY)
    cert_scope = dict(scope, operation=pki.OP)
    issuance = mandate(journal, cert_scope)
    spec = desired(site, net, host, policy)
    key = spec["endpointId"]
    root = issuance["bindRoot"]
    require(root in site["hosts"][host]["paths"]["bindRoots"] and key in certs["servers"]
            and issuance["owners"][key] == [spec["volume"]["uid"], spec["volume"]["gid"]], CUSTODY)
    for endpoint, pair in issuance["owners"].items():
        certs["servers"][endpoint]["owner"] = pair
    for doc in (policy, issuance):
        promotion.current(doc, "validFrom", promotion.MANDATE, datetime.now(timezone.utc))
    # Do not execute tool paths from a changed issuance mandate before replay.
    issued = promotion.record(pki.path_for(journal, 1, "intent"), CUSTODY)["plan"]
    require(issued["mandateSha256"] == digest(issuance) and issued["desiredSha256"] == digest(certs), CUSTODY)
    installed = publication(inst.ROOT, journal, policy, issuance)
    material = pki.Material(inst, journal, certs, issuance, book)
    material.inputs("inspect")
    state = material.read()
    require(state["location"] == "installed", CUSTODY)
    pair = pki.folder(Path(root) / "pki", "server", key)
    spec.update(state["resources"]["server:" + key])
    adapter = networks.Linux(path)

    def recheck():
        # Replay 09/10, then reread the exact 11/12 mandates after slow probes.
        matches(networks.authorize(inst, cfg, source, prior)[4], pins, DRIFT)
        for target, expected in ((cert_scope, issuance), (scope, policy)):
            current = mandate(journal, target)
            matches(current, expected, promotion.MANDATE)
            promotion.current(current, "validFrom", promotion.MANDATE, datetime.now(timezone.utc))

    client = Local(journal, spec, policy, adapter, path, pair, book, recheck)
    live = adapter.inventory()
    check_address(spec, live)
    engine = client.engine(live, done)
    # engine() has verified the one new endpoint and its three mounts. All
    # other consumers, including bind aliases, remain subject to 10 and 11.
    view = SimpleNamespace(inventory=lambda: live, source_identity=adapter.source_identity,
                           tree_identities=adapter.tree_identities, resolve=adapter.resolve,
                           probe_network=adapter.probe_network, route=adapter.route)
    readonly = pki.published_mounts(site, net, certs, PurePosixPath(root) / "pki")
    proof, socket_id = pki.network_proof(inst.ROOT, journal, pins, net, view, used, root, readonly)
    require(proof == policy["networksReceiptSha256"] == issuance["networksReceiptSha256"], DRIFT)
    volume = volume_facts(journal, spec, net, adapter, live, proof)
    cert_pins = {**identity, **cert_scope, "step": "11", "seedRef": cfg["seedRef"],
                 "configSha256": digest(cfg), "mandateSha256": digest(issuance), "desiredSha256": digest(certs),
                 "networksReceiptSha256": proof, "networkInputsSha256": digest([pins, socket_id])}
    action, _, _, _, last = pki.history(inst.ROOT, journal, cert_pins, certs, state, used, None)
    require(action in ("verify", "ready") and last, CUSTODY)
    bindings = database_pins(cfg, identity, scope, policy, spec, proof, installed,
                             digest([volume, cert_pins, client.binding]))
    return journal, bindings, used, spec, client, engine, recheck


def path_for(journal, attempt, kind):
    return journal / f"site-postgresql-{attempt:08d}.{kind}.json"


def seal_path(root, attempt):
    return root.with_name(f"{root.name}-site-postgresql-{attempt:08d}.closed.json")


def close(inst, journal, attempt, result):
    bootstrap.append_record(inst, path_for(journal, attempt, "result"), result)
    path = seal_path(inst.ROOT, attempt)
    bootstrap.root_tree(path.parent)
    seal = bootstrap.closure(attempt, digest(result))
    pki.write_file(path, canonical(seal))
    inst.sync_dir(path.parent)
    matches(promotion.record(path, RECONCILE), seal, RECONCILE)


def reviewed(journal, plan, used):
    review = promotion.record(journal / ("a2-review-" + plan["planSha256"] + ".json"), REVIEW)
    bootstrap.verify_review(review, plan, REVIEW, contract=REVIEW_CONTRACT)
    require(used.isdisjoint(promotion.review_keys(review)), REVIEW)
    return review


def proposal(pins, before, action, attempt, previous, recovery):
    doc = {"contract": "ouf.site-postgresql-plan.v1", **pins, "status": "PLANNED", "phase": "plan",
           "action": action, "factsSha256": digest(before), "before": before, **recovery}
    return bootstrap.bind_attempt(doc, attempt, previous)


def receipt(intent, resources, probes, status, finished, duration, returned=None):
    plan = intent["plan"]
    result = {**{k: v for k, v in plan.items() if k != "before"},
              **{k: intent["review"][k] for k in ("reviewRef", "runId", "runAttempt", "jobId")},
              "contract": "ouf.install-receipt.v1", "phase": "apply", "status": status,
              "startedAt": intent["startedAt"], "finishedAt": finished, "durationMs": duration,
              "intentSha256": digest(intent), "readbackSha256": digest(resources),
              "resources": resources, "probes": probes, "artifacts": [], "migrations": []}
    if status == "READY":
        engine = resources["engine"]
        # The custodian can extract each native proof for 09 without exporting
        # the database host's mandate, connection details or other databases.
        result["readbacks"] = {
            key: {"contract": "ouf.a2-readback.v1", "operation": "database-check", "status": "READY",
                  "native": {"kind": "database", "resourceId": key, "hostId": plan["hostId"]},
                  "cid": engine["cid"], "frameSha256": engine["frameSha256"]}
            for key in resources["catalog"]["databases"]}
    if returned is not None:
        require(plan["action"] == "create" and re.fullmatch("[a-f0-9]{64}", returned), RECONCILE)
        result["returnedCid"] = returned
    if status != "READY":
        result["reasonCode"] = RECONCILE if status == "UNCERTAIN" else "POSTGRES_SETUP_PENDING"
    return result


def prefix(root, journal):
    """Locate the closed prefix without trusting it for authorization or SQL."""
    files = set(journal.glob("site-postgresql-*")) | set(root.parent.glob(root.name + "-site-postgresql-*"))
    rows = []

    def take(path):
        require(path in files, RECONCILE)
        files.remove(path)
        return promotion.record(path, RECONCILE)

    while files:
        i = len(rows) + 1
        intent = take(path_for(journal, i, "intent"))
        result = returned = None
        if path_for(journal, i, "returned") in files:
            reply = take(path_for(journal, i, "returned"))
            returned = reply["cid"]
            require(i == 1 and re.fullmatch("[a-f0-9]{64}", returned), RECONCILE)
            matches(reply, {"intentSha256": digest(intent), "cid": returned}, RECONCILE)
        if path_for(journal, i, "result") in files:
            result = take(path_for(journal, i, "result"))
            matches(take(seal_path(root, i)), bootstrap.closure(i, digest(result)), RECONCILE)
            require(result.get("returnedCid") == returned, RECONCILE)
        rows.append((intent, result, returned))
    return rows


def check_recovery(row, state, observed, action):
    """A completed readback pins the effect even if the final grant check failed."""
    intent, result, _ = row
    plan = intent["plan"]
    if "resume_plan" in plan or (result and canonical(state) != canonical(plan["before"])):
        matches(observed, state, RECONCILE)
    else:
        continuity(state, observed, action)


def history(journal, pins, spec, used, rows, resume):
    done, recovery, previous, last = [], {}, None, None
    sequence = actions(spec)
    state = {}
    for attempt, (intent, result, returned) in enumerate(rows, 1):
        require(set(intent) == {"plan", "review", "startedAt"} and len(done) < len(sequence), RECONCILE)
        action = sequence[len(done)]
        before = intent["plan"]["before"]
        if recovery:
            # A recovery only attests the precise observed effect, with its own job.
            action = "reconcile:" + action
        elif action == "roles":
            matches(before["engine"], state["engine"], DRIFT)
        else:
            matches(before, state, DRIFT)
        plan = proposal(pins, before, action, attempt, previous, recovery)
        matches(intent["plan"], plan, RECONCILE)
        approval = reviewed(journal, plan, used)
        matches(intent["review"], approval, REVIEW)
        used.update(promotion.review_keys(approval))
        started = bootstrap.utc_timestamp(intent["startedAt"])
        if recovery:
            check_recovery(rows[attempt - 2], state, before, sequence[len(done)])
        if result is not None:
            duration = result["durationMs"]
            require(type(duration) is int and duration >= 0 and
                    bootstrap.utc_timestamp(result["finishedAt"]) >= started, RECONCILE)
            uncertain = result["status"] == "UNCERTAIN"
            status = "UNCERTAIN" if uncertain else completed_status(spec, action)
            state = before if recovery else result["resources"]
            matches(result, receipt(intent, state, result["probes"] if status == "READY" else [],
                                    status, result["finishedAt"], duration, returned), RECONCILE)
            if action == "create" and not uncertain:
                require(state["engine"]["cid"] == returned, RECONCILE)
            if not recovery and (not uncertain or canonical(state) != canonical(before)):
                continuity(before, state, action)
            if status == "READY":
                check_probes(spec, result["probes"])
            previous = digest(result)
        if result is None or result["status"] == "UNCERTAIN":
            recovery = {"resume_plan": recovery.get("resume_plan", plan["planSha256"]),
                        "previousIntentSha256": digest(intent)}
            if result is None:
                state = before
        else:
            done.append(sequence[len(done)])
            last, recovery = result, {}
    require(resume == recovery.get("resume_plan") or
            (not recovery and last and resume == last.get("resume_plan")), RECONCILE)
    return done, state, recovery, previous, last


def check_probes(spec, rows):
    expected = [(k, field) for k in spec["databases"] for field in LOGINS]
    require(len(rows) == len(expected), TLS)
    for row, (key, field) in zip(rows, expected):
        duration = row["durationMs"]
        require(type(duration) is int and duration >= 0, TLS)
        matches(row, {"name": "sql-verify-full", "databaseId": key, "role": field,
                      "status": "VERIFIED", "durationMs": duration}, TLS)


def continuity(before, after, action):
    """Only the planned resource can change. OIDs survive activation and restart."""
    if action == "create":
        require(not before and after["engine"]["cid"], DRIFT)
        return
    matches(before["engine"], after["engine"], DRIFT)
    if action == "start":
        return
    old, new = before["catalog"], after["catalog"]
    for key in ("systemIdentifier", "version", "available", "capacity"):
        matches(old[key], new[key], DRIFT)
    if action != "roles":
        for role, row in old["roles"].items():
            require(row["oid"] == new["roles"][role]["oid"], DRIFT)
    for key, row in old["databases"].items():
        if action == "prepare:" + key:
            require(row["oid"] == new["databases"][key]["oid"], DRIFT)
        else:
            matches(row, new["databases"][key], DRIFT)


def observe(inst, cfg, source, args, book, rows, *, after=None):
    predicted = []
    for intent, result, _ in rows:
        if result and result["status"] != "UNCERTAIN":
            predicted.append(intent["plan"]["action"].removeprefix("reconcile:"))
    pending = rows and (not rows[-1][1] or rows[-1][1]["status"] == "UNCERTAIN")
    if pending:
        require(args.resume_plan_sha256, RECONCILE)
        predicted.append(rows[-1][0]["plan"]["action"].removeprefix("reconcile:"))
    if after and not pending:
        predicted.append(after["action"])
    journal, pins, used, spec, client, engine, recheck = foundation(inst, cfg, source, args, book, predicted)
    done, prior, recovery, previous, last = history(journal, pins, spec, used, rows, args.resume_plan_sha256)
    sequence = actions(spec)
    require(predicted == sequence[:len(predicted)], DRIFT)
    state, probes = {}, []
    if engine:
        state = {"engine": engine}
        if rows and rows[0][2]:
            require(rows[0][2] == engine["cid"], RECONCILE)
        if prior:
            matches(engine, prior["engine"], DRIFT)
    starting = (pending or after) and predicted[-1] == "start"
    if "start" in predicted and not starting:
        client.tls()
        state["catalog"], probes = sql_facts(spec, client, predicted)
        state["endpoint"] = {k: spec["endpoint"][k] for k in ("hostId", "tlsName", "listenPort", "caRef")}
        state.update({k: spec[k] for k in ("volumeId", "endpointId", "leafSha256")})
        state["backupRef"] = spec["volume"]["backupRef"]
        state["capacity"] = {"extensions": spec["extensions"], "primary": True,
                             "migrationSteps": sorted({"24" if d["module"] == "mcp" else "23"
                                                       for d in spec["databases"].values() if d["module"]})}
    if pending:
        check_recovery(rows[-1], prior, state, predicted[-1])
    elif after:
        continuity(after["before"], state, predicted[-1])
    elif done == ["create", "start"]:
        matches(prior["engine"], engine, DRIFT)
    else:
        matches(prior, state, DRIFT)
    if len(done) == len(sequence):
        return None, last, state, probes, client, used, recheck
    action = ("reconcile:" if pending else "") + sequence[len(done)]
    plan = proposal(pins, state, action, len(rows) + 1, previous, recovery)
    return plan, last, state, probes, client, used, recheck


def execute(inst, args, source, cfg, book):
    journal = Path(cfg["paths"]["journal"])
    bootstrap.private_dir(journal, 0)
    rows = prefix(inst.ROOT, journal)

    def inspect(after=None):
        return observe(inst, cfg, source, args, book, rows, after=after)

    plan, last, state, _, _, used, recheck = inspect()
    recheck()
    if args.resume_plan_sha256 and plan and "resume_plan" not in plan:
        require(args.mode == "apply" and last and args.plan_sha256 == last["planSha256"], RECONCILE)
    if not plan or (args.mode == "apply" and last and args.plan_sha256 == last["planSha256"]
                    and "resume_plan" not in plan):
        require(args.mode == "plan" or args.plan_sha256 == last["planSha256"], DRIFT)
        return {"status": "UNCHANGED", "planSha256": last["planSha256"],
                "previousReceiptSha256": digest(last), "readbackSha256": digest(state)}
    if args.mode == "plan":
        return plan
    require(args.plan_sha256 == plan["planSha256"], DRIFT)
    review = reviewed(journal, plan, used)
    attempt = plan["attempt"]
    intent_path = path_for(journal, attempt, "intent")

    def verify(expected_rows):
        fresh, _, _, _, local, seen, authorize = inspect()
        matches(fresh, plan, DRIFT)
        matches(reviewed(journal, plan, seen), review, REVIEW)
        matches(prefix(inst.ROOT, journal), expected_rows, RECONCILE)
        authorize()
        return local

    verify(rows)
    clock = time.monotonic_ns()
    started = datetime.now(timezone.utc)
    intent = {"plan": plan, "review": review, "startedAt": started.isoformat()}
    bootstrap.append_record(inst, intent_path, intent)
    created = None
    observed = state
    try:
        client = verify([*rows, (intent, None, None)])
        if "resume_plan" not in plan:
            created = client.mutate(plan["action"])
            if plan["action"] == "create":
                require(isinstance(created, str) and re.fullmatch("[a-f0-9]{64}", created), RECONCILE)
                bootstrap.append_record(inst, path_for(journal, attempt, "returned"),
                                        {"intentSha256": digest(intent), "cid": created})
        fresh, _, observed, probes, _, seen, recheck = inspect(plan)
        if created:
            require(observed["engine"]["cid"] == created, RECONCILE)
        if "resume_plan" in plan:
            matches(observed, state, DRIFT)
        for key in plan.keys() - {"planSha256", "before", "factsSha256"}:
            matches(fresh[key], plan[key], DRIFT)
        matches(reviewed(journal, plan, seen), review, REVIEW)
        matches(prefix(inst.ROOT, journal), [*rows, (intent, None, created)], RECONCILE)
        status = completed_status(client.spec, plan["action"])
        if status == "READY":
            check_probes(client.spec, probes)
        recheck()
    except Exception:
        result = receipt(intent, observed, [], "UNCERTAIN", datetime.now(timezone.utc).isoformat(),
                         (time.monotonic_ns() - clock) // 1_000_000, created)
        close(inst, journal, attempt, result)
        raise bootstrap.Invalid(RECONCILE, "$.paths.journal") from None
    finished = datetime.now(timezone.utc)
    require(finished >= started, RECONCILE)
    result = receipt(intent, observed, probes, status, finished.isoformat(),
                     (time.monotonic_ns() - clock) // 1_000_000, created)
    close(inst, journal, attempt, result)
    return result


def run(inst, args, source, cfg):
    code = inst.REPO / "tools/cert_autorenew"

    def blob(name):
        return subprocess.check_output(
            ["/usr/bin/git", "-C", str(inst.REPO), "cat-file", "blob",
             cfg["deployCommit"] + ":tools/cert_autorenew/" + name],
            env={"PATH": "/usr/bin:/bin", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1"},
            stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    try:
        with networks.dependencies(inst, cfg), pki.renewal(code, blob) as book:
            result = execute(inst, args, source, cfg, book)
    except bootstrap.Invalid:
        raise
    except Exception:
        raise bootstrap.Invalid(SQL, "$.storage.databases.*") from None
    print(canonical(result).decode())
