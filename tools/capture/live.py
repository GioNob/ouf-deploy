"""Read-only adapters. No raw subprocess errors or HTTP bodies cross the CLI."""
import base64
import http.client
import hashlib
import json
from pathlib import Path
import re
import ssl
import subprocess
from urllib.parse import quote, urlsplit

from .contract import Held, canonical, custody, require, unique, sha
from .host import ETCD_AUTH

GATEWAY = ("routes", "services", "upstreams", "plugin_configs", "consumers",
           "global_rules", "plugin_metadata", "ssls")
REQUIRED = {"keycloak", "gateway", "postgres", "roles", "schemas", "permissions",
            "mcp", "semantic", "etcd", "storage", "proxy", "kernel", "services",
            "docker", "network", "actions"}
PRIVATE = re.compile(r"(?i)private[-_. ]?key|signing[-_. ]?key|^secret$|^keystore(password)?$")
PEM = re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----|AGE-SECRET-KEY-1[A-Z0-9]{32}")


def load(raw):
    return json.loads(raw, object_pairs_hook=unique)


def fail(name, reason, action, blocking=True):
    if blocking:
        raise Held(reason + ": " + name)


def unordered(key, items):
    if key in {"groups", "users", "clients", "clientScopes", "realmRoles", "defaultClientScopes",
               "optionalClientScopes", "protocolMappers", "requiredActions", "redirectUris", "webOrigins"}:
        return sorted(items, key=canonical)
    return items


def normal(kind, obj):
    """Object order never matters. Preserve order of executions and ordered plugins."""
    if isinstance(obj, dict):
        result = {}
        for key, value in obj.items():
            if kind == "gateway" and key in ("create_time", "update_time"):
                continue
            if kind == "keycloak" and key in ("credentials", "secret", "access", "notBeforeGenerated"):
                continue
            child = normal(kind, value)
            result[key] = unordered(key, child) if kind == "keycloak" and isinstance(child, list) else child
        return result
    if isinstance(obj, list):
        return [normal(kind, x) for x in obj]
    return obj


def differences(file, effective):
    return [kind + "/" + key for kind in sorted(set(file) | set(effective))
            for key in sorted(set(file.get(kind, {})) | set(effective.get(kind, {})))
            if normal("gateway", file.get(kind, {}).get(key)) !=
               normal("gateway", effective.get(kind, {}).get(key))]


def gateway_file(value):
    result = {}
    if "resources" in value:
        for item in value["resources"]:
            group = result.setdefault(item["kind"], {})
            key = str(item["id"])
            require(key not in group, "DUPLICATE_GATEWAY_ID")
            group[key] = item["body"]
    else:
        for kind, group in value.items():
            if kind not in GATEWAY:
                continue
            if isinstance(group, list):
                indexed = {str(r["id"]): r for r in group}
                require(len(indexed) == len(group), "DUPLICATE_GATEWAY_ID")
                group = indexed
            if isinstance(group, dict):
                result[kind] = group
    return result


def etcd(host, cid, prefix, issue=fail, *, inventory=None, classify=None):
    require(prefix.startswith("/") and prefix.endswith("/") and prefix != "/", "ETCD_PREFIX")
    selector = "" if inventory is not None else prefix
    if cid in getattr(host, "direct_etcd", ()):
        obj = load(host.read("exec", cid, "etcdctl", "get", selector, "--prefix", "-w", "json"))
    else:
        obj = load(host.read("exec", cid, "sh", "-c",
            ETCD_AUTH + 'exec etcdctl get "$1" --prefix -w json', "capture", selector))
    rows = obj.get("kvs", [])
    require(not obj.get("more") and len(rows) == int(obj["count"]), "ETCD_PARTIAL")
    result = {}
    for index, pair in enumerate(rows):
        path = prefix + str(index)
        try:
            raw_key = base64.b64decode(pair["key"], validate=True)
            if inventory is not None and not raw_key.startswith(prefix.encode()):
                from .survey import RAW_KEY, FORBIDDEN
                value = base64.b64decode(pair.get("value", ""), validate=True)
                ref = sha(raw_key)
                if (PEM.search(value) or RAW_KEY.search(value) or
                        FORBIDDEN.search(raw_key.decode(errors="ignore"))):
                    inventory["etcdMode"] = "logical-d072"
                    issue(ref, "D072 chiave etcd esclusa", "Rigenerare in sede", False)
                    continue
                cls, _ = classify("etcd", ref, len(raw_key) + len(value))
                if cls in ("configurazione", "dati", "prova"):
                    inventory.setdefault("etcdExtra", {})[ref] = pair
                elif "etcdMode" not in inventory:
                    inventory["etcdMode"] = "logical"
                continue
            path = raw_key.decode()
            require(path.startswith(prefix), "ETCD_PATH")
            kind, _, key = path[len(prefix):].partition("/")
            value = base64.b64decode(pair.get("value", ""), validate=True)
            if not key:
                require(value in (b"", b"init_dir"), "ETCD_UNKNOWN")
                continue
            group = result.setdefault(kind, {})
            require(key not in group, "ETCD_DUPLICATE")
            body = load(value)
            canonical(body)
            group[key] = body
        except (Held, TypeError, KeyError, ValueError, RecursionError):
            issue(path, "Risorsa etcd illeggibile o duplicata", "Controllare prefisso, chiave e formato della risorsa")
    return result


def api(binding, path, method="GET"):
    url = urlsplit(binding["url"])
    require(url.scheme == "https" and url.hostname and not (url.username or url.query or url.fragment),
            "HTTPS_REQUIRED")
    custody(binding["ca"])
    headers = {"Accept": "application/json"}
    if "tokenFile" in binding:
        token = Path(binding["tokenFile"])
        custody(token)
        require(not token.stat().st_mode & 0o077, "TOKEN_PERMISSIONS")
        headers["Authorization"] = "Bearer " + token.read_text().strip()
    conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=30,
                                       context=ssl.create_default_context(cafile=binding["ca"]))
    try:
        conn.request(method, url.path.rstrip("/") + path, headers=headers)
        response = conn.getresponse()
        require(response.status == 200, "READ_FAILED")
        return load(response.read())
    finally:
        conn.close()


def realm_export(obj):
    for kind, providers in obj.get("components", {}).items():
        if kind.endswith("KeyProvider"):
            for provider in providers:
                config = provider["config"]
                for key in list(config):
                    if PRIVATE.search(key):
                        del config[key]
    for key in ("privateKey", "codeSecret"):
        obj.pop(key, None)
    return obj


def realms(binding):
    def get(path, method="GET"):
        return api(binding, "/admin/realms" + path, method)
    result = {}
    for item in get(""):
        name = item["realm"]
        base = "/" + quote(name, safe="")
        # Keycloak implements its read-only partial export as POST. Never invoke kc export on live storage.
        realm = get(base + "/partial-export?exportClients=true&exportGroupsAndRoles=true", "POST")
        require(name == realm["realm"] and name not in result, "REALM_CHANGED")
        users, members = [], set()
        total = initial_total = get(base + "/users/count")
        accounts = []
        for client in realm["clients"]:
            if client.get("serviceAccountsEnabled"):
                accounts.append(get(base + "/clients/" + quote(client["id"], safe="") + "/service-account-user"))
        while len(users) < total or accounts:
            if len(users) < total:
                page = get(base + f"/users?first={len(users)}&max=100&briefRepresentation=false")
                require(page, "USERS_TRUNCATED")
            else:
                page = [u for u in accounts if u["id"] not in members]
                accounts = []
                total += len(page)
            for user in page:
                key = user["id"]
                require(key not in members, "USER_DUPLICATE")
                members.add(key)
                path = base + "/users/" + quote(key, safe="")
                user = get(path)
                roles = get(path + "/role-mappings")
                user["realmRoles"] = [r["name"] for r in roles.get("realmMappings", [])]
                user["clientRoles"] = {k: [r["name"] for r in v["mappings"]]
                                       for k, v in roles.get("clientMappings", {}).items()}
                groups = []
                while batch := get(path + f"/groups?first={len(groups)}&max=100"):
                    require(not set(groups).intersection(g["path"] for g in batch), "GROUP_DUPLICATE")
                    groups.extend(g["path"] for g in batch)
                user["groups"] = sorted(groups)
                users.append(user)
        require(len(users) == total and initial_total == get(base + "/users/count"), "USERS_CHANGED")
        realm["users"] = sorted(users, key=lambda x: x["id"])
        clients = get(base + "/clients-count")
        require(len(realm["clients"]) == (clients["count"] if isinstance(clients, dict) else clients), "CLIENTS_CHANGED")
        result[name] = realm_export(realm)
    require(set(result) == {r["realm"] for r in get("")}, "REALMS_CHANGED")
    return result


class CopyIndex:
    """Fingerprint exactly the filtered COPY records, ignoring pg_dump's random restrict tokens."""
    def __init__(self, files):
        self.database = self.table = None
        self.tables = {}
        self.links = {}
        for row in files.values():
            for table, column, ref in row.get("links", []):
                self.links.setdefault(table, {}).setdefault(column, set()).add(ref)

    def line(self, row):
        if self.table:
            if row.rstrip(b"\r\n") == b"\\.":
                self.tables[sha(self.table.encode())] = self.digest.hexdigest()
                self.table = None
                return
            self.digest.update(row)
            if self.columns:
                values = row.rstrip(b"\r\n").split(b"\t")
                for i, wanted in self.columns:
                    if values[i] != b"\\N":
                        wanted.discard(sha(values[i]))
        elif row.startswith(b"-- ouf-database "):
            self.database = row.split()[2].decode()
        elif self.database and row.startswith(b"COPY ") and row.rstrip().endswith(b" FROM stdin;"):
            name = row.split()[1].decode().replace('"', '').replace(".", "/")
            self.table = self.database + "/" + name
            require(sha(self.table.encode()) not in self.tables, "DUPLICATE_COPY")
            self.digest = hashlib.sha256(row)
            names = row.partition(b"(")[2].partition(b")")[0].decode().replace('"', '').split(", ")
            self.columns = [(i, refs) for i, name in enumerate(names)
                            if (refs := self.links.get(self.table, {}).get(name))]

    def finish(self, tables, *, links=True):
        require(not self.table, "PARTIAL_SQL")
        for table, cls in tables.items():
            if cls not in ("ricreabile", "escluso per regola", "partitioned"):
                require(sha(table.encode()) in self.tables, "MISSING_TABLE_DATA")
        if links:
            require(not any(refs for cols in self.links.values() for refs in cols.values()), "RECEIPT_SQL_MISMATCH")
        return self.tables


class DumpFilter:
    """Preserve COPY syntax, remove Keycloak signing material even across pipe boundaries."""
    def __init__(self, sink, tables=None, index=None, *, iam=False):
        self.iam = iam
        self.copy = index
        self.expected = {path.split("/", 1)[1]: n for path, n in (tables or {}).items()}
        self.observed = {}
        self.table = None
        self.sink = sink
        self.pending = bytearray()
        self.index = None

    def write(self, data):
        self.pending.extend(data)
        start = 0
        while (end := self.pending.find(b"\n", start)) >= 0:
            row = bytes(self.pending[start:end+1])
            start = end + 1
            if self.table:
                if row.rstrip(b"\r\n") == b"\\.":
                    self.table = None
                else:
                    self.observed[self.table] += 1
            elif self.expected and row.startswith(b"COPY "):
                table = row.split()[1].replace(b'"', b'').decode().replace(".", "/")
                if table in self.expected:
                    self.table = table
                    self.observed[table] = 0
            if self.index is not None:
                if row.rstrip(b"\r\n") == b"\\.":
                    self.index = None
                elif PRIVATE.search(row.split(b"\t")[self.index].strip().decode()):
                    # Outside the declared IAM dump a similarly named table needs explicit review.
                    require(self.copy is None or self.iam, "D072_UNCLASSIFIED_COMPONENT")
                    continue
            elif re.match(rb'(?i)COPY (?:[^ ]+\.)?"?component_config"? ', row):
                cols = row.split(b"(", 1)[1].split(b")", 1)[0].replace(b'"', b"").split(b", ")
                self.index = [col.lower() for col in cols].index(b"name")
            require(not PEM.search(row), "D072_DUMP_PRIVATE_KEY")
            if self.copy:
                self.copy.line(row)
            self.sink.write(row)
        del self.pending[:start]
        return len(data)

    def finish(self):
        require(not self.table and self.expected == self.observed, "IAM_DUMP_CHANGED_OR_INCOMPLETE")
        require(not self.pending.strip() and self.index is None, "PARTIAL_SQL")
        if self.pending:
            self.sink.write(self.pending)


def sql(host, cid, db, query):
    require(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", db), "DATABASE_NAME")
    raw = host.read("exec", "-e", "PGOPTIONS=-c default_transaction_read_only=on", cid,
                    "psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-U", host.cfg["postgres"]["user"],
                    "-d", db, "-c", "SELECT coalesce(json_agg(t),'[]') FROM (" + query + ") t")
    return load(raw)


IAM_TABLES = ("realm", "client", "protocol_mapper", "authentication_flow", "keycloak_role",
              "keycloak_group", "user_entity", "offline_user_session", "offline_client_session")


def databases(host, cid, inv, classify, issue=fail):
    s = host.cfg["survey"]
    result = {k: {} for k in ("postgres", "roles", "schemas", "permissions", "mcp", "semantic", "tables")}
    for db, connect, _ in inv["databases"]:
        if not connect:
            if db != "template0":
                issue(db, "Banca non accessibile", "Controllare datallowconn e permessi")
            continue
        def query(q):
            try:
                return sql(host, cid, db, q)
            except (Held, OSError, ValueError, subprocess.SubprocessError):
                issue(db + "/" + q.partition(" FROM ")[2].split(" ")[0].replace('"', ''),
                      "Lettura SQL incompleta", "Controllare banca, schema e permessi di lettura")
                return []
        result["postgres"][db] = {r["name"]: r for r in query(
            "SELECT name,setting,boot_val,source,sourcefile,unit FROM pg_settings ORDER BY name")}
        result["roles"][db] = query("SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,"
                                    "rolcanlogin,rolreplication,rolconfig FROM pg_roles ORDER BY rolname")
        result["permissions"][db] = dict(
            members=query("SELECT * FROM pg_auth_members ORDER BY roleid,member,grantor"),
            grants=query("SELECT * FROM information_schema.table_privileges ORDER BY 1,2,3,4,5,6"),
            defaults=query("SELECT * FROM pg_default_acl ORDER BY oid"),
            databases=query("SELECT datname,datacl FROM pg_database ORDER BY datname"))
        result["schemas"][db] = query("SELECT nspname,nspacl FROM pg_namespace "
                                      "WHERE nspname NOT LIKE 'pg_temp_%' ORDER BY nspname")
        tables = query("SELECT schemaname,tablename, (SELECT relkind FROM pg_class WHERE oid = "
                       "format('%I.%I',schemaname,tablename)::regclass) AS kind FROM pg_tables WHERE schemaname NOT IN "
                       "('pg_catalog','information_schema') ORDER BY 1,2")
        for t in tables:
            schema, table = t["schemaname"], t["tablename"]
            path = "/".join([db, schema, table])
            if not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", x) for x in (schema, table)):
                issue(path, "Identificatore SQL non supportato", "Verificare il nome nel catalogo")
                continue
            if t.get("kind") == "p":
                result["tables"][path] = "partitioned"
                continue
            if db == s["iamDatabase"]:
                result["tables"][path] = "IAM"
                if s.get("keycloak", {}).get("mode") == "postgres" and table in IAM_TABLES:
                    rows = query(f'SELECT count(*) AS n FROM "{schema}"."{table}"')
                    if rows:
                        iam = result.setdefault("keycloak", {"mode": "postgres", "tables": {}})
                        iam["tables"][path] = rows[0]["n"]
                        if table == "realm":
                            names = query(f'SELECT name FROM "{schema}"."realm" ORDER BY name')
                            iam["realms"] = [r["name"] for r in names]
                            if len(names) != rows[0]["n"]:
                                issue(path, "Elenco realm incompleto", "Controllare la banca IAM")
                continue
            cls, family = classify("table", path, 0)
            result["tables"][path] = cls
            if cls in ("configurazione", "prova"):
                if family in REQUIRED - {"mcp", "semantic"} or family == "tables":
                    issue(path, "Famiglia SQL riservata", "Scegliere una famiglia distinta dai lettori di sistema")
                    continue
                count = query(f'SELECT count(*) AS n FROM "{schema}"."{table}"')
                records = query(f'SELECT * FROM "{schema}"."{table}" t ORDER BY to_jsonb(t)::text')
                if not count or count[0]["n"] != len(records):
                    issue(path, "Conteggio righe cambiato", "Stabilizzare le scritture e ripetere il piano")
                    continue
                result.setdefault(family, {})[path] = records
    return result


def command(*args):
    return subprocess.check_output(args, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
                                   stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=90, text=True)


def pairs(text):
    return {k.strip(): v.strip() for line in text.splitlines()
            for k, sep, v in [line.partition("=")] if sep}


def kernel():
    # Counters and random values are observations, never settings.
    volatile = {"kernel.random.uuid", "kernel.random.entropy_avail", "kernel.ns_last_pid",
                "fs.file-nr", "fs.inode-nr", "fs.inode-state", "fs.dentry-state",
                "net.netfilter.nf_conntrack_count", "kernel.pty.nr"}
    return {k: v for k, v in pairs(command("sysctl", "-a")).items() if k not in volatile}


def engine(host):
    data = load(host.read("info", "--format", "{{json .}}"))
    for name in ("SystemTime", "NGoroutines", "NFd", "NEventsListener", "ContainersRunning",
                 "ContainersPaused", "ContainersStopped", "Images", "Containers"):
        data.pop(name, None)
    return data


def services(issue=fail):
    units = command("systemctl", "list-unit-files", "ouf-*", "docker.service",
                    "--no-legend", "--no-pager").splitlines()
    properties = "ExecStart,ExecStartPre,ExecStartPost,ExecStop,ExecReload,Environment,EnvironmentFiles,User,Group," \
                 "WorkingDirectory,StateDirectory,ConfigurationDirectory,LogsDirectory," \
                 "Restart,RestartUSec,MemoryMax,CPUQuotaPerSecUSec,UnitFileState,FragmentPath,DropInPaths"
    result = {}
    for line in units:
        if line.strip():
            unit = line.split()[0]
            try:
                result[unit] = pairs(command("systemctl", "show", "--property="+properties, unit))
            except (OSError, ValueError, subprocess.SubprocessError):
                issue(unit, "Unità illeggibile", "Verificare systemctl show e permessi")
    return result


def workflows(root):
    names = set()
    for path in sorted(Path(root).glob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        for kind, key in re.findall(r"\b(vars|secrets|env)(?:\.|\[['\"])([A-Za-z_][A-Za-z_0-9]*)", text):
            names.add(kind + "." + key)
        for key in re.findall(r"(?m)^\s*environment:\s*(?:name:\s*)?['\"]?([\w.-]+)", text):
            names.add("environment." + key)
        for name in re.findall(r"(?m)^\s*environment:\s*\n\s+name:\s*['\"]?([\w.-]+)", text):
            names.add("environment." + name)
        for block in re.finditer(r"(?m)^( *)env:\s*\n((?:\1 +[^\n]*\n)+)", text):
            names.update("env."+key for key in re.findall(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*):", block[2]))
    return {k: "solo nome" for k in sorted(names)}


def collect(host, inv, classify, issue=fail):
    cfg = host.cfg
    s = cfg["survey"]
    ids = {c["name"]: c["cid"] for c in inv["containers"]}
    cid = ids.get(cfg["etcd"]["container"])
    members = ("etcdctl", "member", "list", "-w", "json") if cid in getattr(host, "direct_etcd", ()) else (
        "sh", "-c", ETCD_AUTH + "exec etcdctl member list -w json")
    result = {}
    readers = dict(
        postgres=lambda: databases(host, ids[cfg["postgres"]["container"]], inv, classify, issue),
        gateway=lambda: etcd(host, cid, s["gatewayPrefix"], issue, inventory=inv, classify=classify),
        etcd=lambda: load(host.read("exec", cid, *members))["members"],
        storage=lambda: api(s["storage"], s["storage"]["path"]),
        proxy=lambda: api(s["proxy"], s["proxy"]["path"]),
        kernel=kernel,
        services=lambda: services(issue),
        docker=lambda: engine(host),
        network=lambda: load(command("nft", "-s", "-j", "list", "ruleset"))["nftables"],
        actions=lambda: workflows(s["workflows"]))
    if s["keycloak"].get("mode") not in ("postgres", "iam-data"):
        readers["keycloak"] = lambda: realms(s["keycloak"])
    if cid in getattr(host, "direct_etcd", ()):
        try:
            host.read("exec", cid, "sh", "-c", "command -v flock && command -v stat")
        except Held:
            inv["etcdMode"] = "logical"
    for name, read in readers.items():
        try:
            value = read()
            canonical(value)
            if name == "postgres":
                result.update(value)
            else:
                result[name] = value
        except (Held, OSError, ValueError, TypeError, KeyError, AttributeError, IndexError,
                subprocess.SubprocessError, http.client.HTTPException, RecursionError):
            issue(name, "Lettura incompleta", "Verificare binding, disponibilità e permessi del lettore")

    return result
