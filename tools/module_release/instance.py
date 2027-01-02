"""Plan or reconcile a fresh PostgreSQL 17 peer under the installation lock."""
import argparse
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import subprocess
import tempfile

from . import pg_capacity
from .contract import SHA, digest, matches, require
from .docker import Docker
from .operation import before_effect, confirm, journal_history, named_effect, park, read, reason, reconcile, sync_dir
from .install_operation import check_aliases

DATA = "/var/lib/postgresql/data"
# Only an atomically published cluster may be served. Keep interrupted
# attempts on the same volume, outside PGDATA, for the approved succession.
INIT = """set -eu
if [ ! -e "$PGDATA" ]; then
  tmp=$(mktemp -d "$PGDATA.init.XXXXXXXX")
  chown postgres:postgres "$tmp"
  gosu postgres sh -ec 'cat | initdb -D "$1" --pwfile=/dev/stdin --auth-local=peer --auth-host=scram-sha-256' init "$tmp" < /run/admin-password
HBA_SETUP
  printf '%s' "$OUF_CREATION" > "$tmp/.initialized"
  sync -f "$tmp"
  mv -T "$tmp" "$PGDATA"
  sync -f "$PGDATA"
fi
test "$(cat "$PGDATA/.initialized")" = "$OUF_CREATION"
exec gosu postgres postgres "$@"
"""


DEFAULT_HBA = '''  printf '%s\\n' 'local all postgres peer' 'host all postgres all reject' 'hostssl all all SUBNET scram-sha-256' > "$tmp/pg_hba.conf"'''
RESTRICTED_HBA = """  cat > "$tmp/pg_hba.conf" <<'HBA'
HBA_RULES
HBA
  # capture runs psql and pg_dump as the image user (root). Authenticate
  # the two local OS identities explicitly, on the private socket only.
  printf '%s\\n' 'ouf_local postgres postgres' 'ouf_local root postgres' > "$tmp/pg_ident.conf"
  # Private socket only, outside the readiness probe. Publish no cluster with default service ACLs.
  gosu postgres pg_ctl -D "$tmp" -o "-c listen_addresses= -k $tmp" -w start
  gosu postgres psql -Xwq -v ON_ERROR_STOP=1 -h "$tmp" -d postgres \
    -c 'REVOKE ALL ON DATABASE postgres, template1, template0 FROM PUBLIC'
  gosu postgres pg_ctl -D "$tmp" -m fast -w stop"""


def initialization(p):
    if "databaseRoles" not in p:
        return INIT.replace("HBA_SETUP", DEFAULT_HBA)
    return INIT.replace("HBA_SETUP", RESTRICTED_HBA.replace("HBA_RULES", hba_rules(p)))


def password(root, *, create=False):
    path = root / "password"
    if create:
        def observed():
            if not path.exists():
                return None
            require((root / "password-source.json").is_file(), "PASSWORD_WITHOUT_INTENT")
            source = read(root, "password-source.json")
            require(not path.is_symlink() and path.stat().st_ino == source["inode"], "PASSWORD_CUSTODY")
            sync_dir(root)
            return source

        def publish():
            if not (root / "password-source.json").exists():
                with tempfile.NamedTemporaryFile(dir=root, prefix=".password-", delete=False) as out:
                    out.write(secrets.token_hex(32).encode())
                    out.flush()
                    os.fsync(out.fileno())
                    source = dict(name=Path(out.name).name, inode=os.fstat(out.fileno()).st_ino)
                confirm(root, "password-source.json", source)
            source = read(root, "password-source.json")
            os.replace(root / source["name"], path)
            sync_dir(root)

        reconcile(root, "password", dict(owner=root.name), observed, publish)
    require(path.is_file() and not path.is_symlink() and
            (os.name != "posix" or path.stat().st_mode & 0o077 == 0), "PASSWORD_CUSTODY")
    value = path.read_text("ascii")
    require(matches(SHA, value), "PASSWORD_INCOMPLETE")
    return value


def local(p, cid):
    return ["/usr/bin/docker", "--host", "unix://" + p["dockerSocket"], "exec", "-i", "-u", "postgres",
            cid, "psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-h", "/var/run/postgresql"]


def system_id(p, cid):
    query = b"""BEGIN READ ONLY;
SELECT system_identifier FROM pg_catalog.pg_control_system()
 WHERE current_setting('server_version_num')::int / 10000 = 17;
ROLLBACK;"""
    result = subprocess.run(local(p, cid) + ["-d", "postgres"], input=query,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    value = result.stdout.decode().strip()
    if result.returncode == 2:
        raise ConnectionError
    require(not result.returncode and matches(r"[1-9][0-9]*", value), "POSTGRES_17_IDENTITY_REQUIRED")
    return value


def source_ids(batch):
    """Pin names to immutable CIDs before approval, while the old line may still serve."""
    rt = Docker(batch["instance"])
    ids = {}
    for module, row in batch["origin"]["modules"].items():
        doc = rt.inspect(row["container"])
        require(doc["Name"] == "/" + row["container"] and matches(SHA, doc["Id"])
                and doc["Image"] == row["imageId"], "PREDECESSOR_CHANGED")
        ids[module] = doc["Id"]
    require(len(set(ids.values())) == len(ids), "PREDECESSOR_CHANGED")
    return ids


def source_history(p, cid, module, database):
    from .flyway import HISTORY_QUERY
    schemas = dict(onboarding="ouf_onboarding", udp="ouf_udp", ingestion="ouf_ingestion", semantic="ouf_sem")
    if module == "mcp":
        history = """SELECT json_build_object('history',json_agg(json_build_object(
            'version',version,'checksum',checksum) ORDER BY version)) FROM ouf_mcp.schema_migration"""
    else:
        history = HISTORY_QUERY.replace(':"schema"', schemas[module])
    queue = ""
    if module == "mcp":
        queue = """ AND NOT EXISTS (SELECT FROM ouf_mcp.analysis_batch_column WHERE state IN ('PENDING','RUNNING'))
 AND NOT EXISTS (SELECT FROM ouf_mcp.analysis_batch_choice WHERE effect_state='PENDING')
 AND NOT EXISTS (SELECT FROM ouf_mcp.analysis_batch_mandate
                 WHERE state='PENDING' OR control_fence IS NOT NULL OR control_due IS NOT NULL)"""
    if module == "semantic":
        queue = " AND NOT EXISTS (SELECT FROM ouf_sem.discovery_request WHERE state IN ('PENDING','RUNNING'))"
    sql = f"""BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL search_path=pg_catalog;
SET LOCAL row_security=off;
SELECT NOT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
                   AND backend_type='client backend')
 AND NOT EXISTS (SELECT FROM pg_prepared_xacts WHERE database=current_database()){queue};
{history};
ROLLBACK;"""
    result = subprocess.run(local(p, cid) + ["-d", database], input=sql.encode(), timeout=15,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    idle, raw = result.stdout.splitlines()
    require(idle == b"t", "PREDECESSOR_BUSY")
    rows = json.loads(raw)["history"]
    if module != "mcp":
        if rows and rows[0]["type"] == "SCHEMA":
            marker = rows[0]
            schema = schemas[module]
            require(marker["success"] is True and marker["checksum"] is None and marker["version"] in (None, "0")
                    and marker["script"] in (schema, '"'+schema+'"'), "PREDECESSOR_HISTORY")
            rows = rows[1:]
        require(rows and all(r["success"] is True and r["type"] == "SQL" for r in rows), "PREDECESSOR_HISTORY")
    return rows


def source_frame(batch, ids, *, online=False):
    from .frame import configuration
    origin = batch["origin"]
    rt = Docker(batch["instance"])
    frames = {}
    for name, row in {**origin["modules"], "postgres": dict(imageId=origin["image"])}.items():
        pg = name == "postgres"
        cid = origin["sourceCid"] if pg else ids[name]
        doc = rt.inspect(cid if pg else row["container"])
        state, host = doc["State"], doc["HostConfig"]
        running = pg and online
        config = digest(configuration(doc))
        require(doc["Id"] == cid and doc["Image"] == row["imageId"]
                and (pg or doc["Name"] == "/" + row["container"] and config == row["configSha256"])
                and host["RestartPolicy"]["Name"] == "no" and not state["Restarting"]
                and state["Running"] is running
                and (state["Status"] == "running" and state["Pid"] > 0 if running
                     else state["Status"] == "exited" and state["Pid"] == 0), "PREDECESSOR_NOT_ISOLATED")
        frames[name] = dict(cid=cid, name=doc["Name"][1:], startedAt=state["StartedAt"],
                            restarts=doc["RestartCount"], config=config,
                            mounts=digest(sorted(doc["Mounts"], key=lambda m: m["Destination"])))
    return frames


def source_proof(batch, ids):
    p, origin = batch["instance"], batch["origin"]
    frames = source_frame(batch, ids, online=True)
    cid = origin["sourceCid"]
    require(system_id(p, cid) == origin["sourceSystem"], "PREDECESSOR_DATABASE")
    for module, row in origin["modules"].items():
        history = source_history(p, cid, module, row["database"])
        require(history and digest(history) == row["historySha256"], "PREDECESSOR_HISTORY")
    require(frames == source_frame(batch, ids, online=True), "PREDECESSOR_CHANGED")
    return frames


def verify_stopped(batch, proof):
    ids = {k:v["cid"] for k,v in proof.items()}
    require(source_frame(batch, ids) == proof, "PREDECESSOR_CHANGED")


def hba_rules(p):
    rules = ["local all postgres peer map=ouf_local", "host all postgres all reject"]
    pairs = p.get("databaseRoles", {})
    require(isinstance(pairs, dict) and all(
        matches(r"[a-z][a-z0-9_]*", module) and isinstance(pair, list) and len(pair) == 2
        and all(matches(r"[a-z_][a-z0-9_]{0,62}", name)
                and name not in ("postgres", "template0", "template1", "all")
                for name in pair) and not pair[1].startswith(("ouf_read_", "read_", "evidence_", "ouf_salute_"))
        for module, pair in pairs.items())
        and all(len(set(column)) == len(pairs) for column in zip(*pairs.values())), "INVALID_DATABASE_ROLES")
    readers = p.get("evidenceRoles", {})
    require(isinstance(readers, dict) and readers.keys() <= pairs.keys()
            and all(name == "evidence_"+module and len(name) <= 63 for module, name in readers.items()),
            "INVALID_EVIDENCE_ROLES")
    clients = p.get("databaseClients")
    subnet = IPv4Network(p["subnet"])
    if clients is not None:
        require(isinstance(clients, dict) and pairs and pairs.keys() <= clients.keys()
                and clients.keys() - pairs.keys() <= {"evidence_"+k for k in ("udp", "ingestion") if k in pairs}
                and all(isinstance(v, str) and IPv4Address(v) in subnet and
                        IPv4Address(v) not in (subnet[0], subnet[1], subnet[-1]) for v in clients.values())
                and ("evidenceRoles" not in p or clients.keys() - pairs.keys() == set(readers.values()))
                and len(set(clients.values())) == len(clients), "INVALID_DATABASE_ROLES")
    for module, (db, role) in sorted(pairs.items()):
        if p.get("sourceCid") is None and module in ("onboarding", "semantic", "ingestion", "udp", "mcp"):
            rules.append(f'hostssl "{db}" "ouf_salute_{module}" {subnet[1]}/32 scram-sha-256')
        # Temporary observers still require an explicit, time-limited login and CONNECT.
        users = [f'"{role}"']
        if module in ("semantic", "onboarding", "udp", "ingestion"):
            users.append('"read_'+module+'"')
        if clients is None and module in readers:
            users.append('"'+readers[module]+'"')
        if module == "onboarding":
            users.append('"read_csv"')
        if module in ("onboarding", "semantic"):
            users.append('/^ouf_read_[a-f0-9]{32}$')
        if clients is not None:
            rules.append(f'hostssl "{db}" {users.pop(0)} {clients[module]}/32 scram-sha-256')
            reader = "evidence_"+module
            if reader in clients:
                rules.append(f'hostssl "{db}" "{reader}" {clients[reader]}/32 scram-sha-256')
        if users:
            source = subnet if clients is None else str(subnet[1])+"/32"
            rules.append(f'hostssl "{db}" {",".join(users)} {source} scram-sha-256')
    rules.append("host all all all reject")
    return "\n".join(rules)


def validate_profile(p, path=Path):
    fresh = p.get("sourceCid") is None
    require(set(p) - {"databaseRoles", "evidenceRoles", "databaseClients"} == ({"initialImage"} if fresh else set()) | {"journal", "dockerSocket", "sourceCid", "container", "volume", "network", "subnet",
                       "memoryMiB", "sharedBuffersMiB", "maxConnections", "certFile", "keyFile"}
            and all(matches(r"[a-z][a-z0-9_.-]{1,62}", p[k]) for k in ("container", "volume", "network"))
            and (matches("sha256:" + SHA, p["initialImage"]) if fresh else matches(SHA, p["sourceCid"]))
            and str(IPv4Network(p["subnet"])) == p["subnet"]
            and all(type(p[k]) is int for k in ("memoryMiB", "sharedBuffersMiB", "maxConnections"))
            and 16 <= p["sharedBuffersMiB"] <= p["memoryMiB"] // 2 and 5 <= p["maxConnections"] <= 10000
            and all(path(p[k]).is_absolute() and ".." not in path(p[k]).parts
                    for k in ("journal", "certFile", "keyFile"))
            and p["dockerSocket"].startswith("/"), "INVALID_INSTANCE_PROFILE")
    hba_rules(p)
    pg_capacity.validate(p)


def proposal(p, rt):
    validate_profile(p)
    require(Path(p["journal"]).is_dir()
            and all(Path(p[k]).is_file() for k in ("certFile", "keyFile")), "INVALID_INSTANCE_PROFILE")
    if p["sourceCid"] is None:
        image = p["initialImage"]
        require(rt.api("GET", "/images/" + image + "/json")["Id"] == image, "POSTGRES_CHANGED")
        system = None
    else:
        src = rt.inspect(p["sourceCid"])
        require(src["Id"] == p["sourceCid"] and src["State"]["Running"]
                and matches("sha256:" + SHA, src["Image"]), "POSTGRES_CHANGED")
        image, system = src["Image"], system_id(p, src["Id"])
    net = rt.api("GET", "/networks/" + p["network"])
    require(net["Name"] == p["network"] and net["Driver"] == "bridge" and matches(SHA, net["Id"])
            and [c["Subnet"] for c in net["IPAM"]["Config"] if ":" not in c["Subnet"]] == [p["subnet"]],
            "NETWORK_CHANGED")
    return instance_plan(p, image, net["Id"], system, journal_history)


def instance_plan(p, image, network_id, source_system, history):
    body = dict(p, operation="postgres-instance", image=image, networkId=network_id,
                sourceSystem=source_system, initSha256=digest(initialization(p)),
                settings=["-c", "log_statement=none", "-c", "log_min_error_statement=panic",
                          "-c", "log_parameter_max_length_on_error=0", "-c", "listen_addresses=*", "-c", "ssl=on", "-c", "ssl_cert_file=/run/server.crt",
                          "-c", "ssl_key_file=/run/server.key", "-c", "password_encryption=scram-sha-256",
                          "-c", f"shared_buffers={p['sharedBuffersMiB']}MB", "-c", f"max_connections={p['maxConnections']}"])
    if p["sourceCid"] is None and p.get("databaseRoles"):
        for key, value in pg_capacity.settings(p).items():
            if key not in ("shared_buffers", "max_connections"):
                body["settings"].extend(["-c", f"{key}={value}"])
    # Docker volumes cannot be renamed. Keep the abandoned physical volume
    # and derive the next physical name from the committed abandonment.
    def next_stamp():
        body["requestSha256"] = digest(request(body, PurePosixPath("/journal"), {}))
        return digest(body)

    if p["certFile"] == str(PurePosixPath(p["journal"]).parent / "postgres-tls/server.crt"):
        require(p["keyFile"] == str(PurePosixPath(p["certFile"]).with_suffix(".key")), "TLS_DIRECTORY")
        body["settings"] = [v.replace("/run/server.", "/run/postgres-tls/server.") for v in body["settings"]]
    if history is None:
        next_stamp()
        return body
    for previous in history(Path(p["journal"]), "instance-", "abandoned.json", next_stamp):
        body.update(volume=p["volume"] + "-" + previous, previousInstance=previous)
    return body


def request(body, root, labels):
    from .protections import host
    mounts = [{"Type": "volume", "Source": body["volume"], "Target": DATA, "VolumeOptions": {"NoCopy": True}}]
    sources = [(root / "password", "admin-password")]
    if "ssl_cert_file=/run/postgres-tls/server.crt" in body["settings"]:
        sources.append((PurePosixPath(body["certFile"]).parent, "postgres-tls"))
    else:
        sources.extend([(body["certFile"], "server.crt"), (body["keyFile"], "server.key")])
    for src, name in sources:
        mounts.append(dict(Type="bind", Source=str(src), Target="/run/" + name, ReadOnly=True))
    return dict(Image=body["image"], Labels=labels, Env=["PGDATA=" + DATA + "/cluster",
                "OUF_CREATION=" + labels.get("ouf.postgres.creation", "0"*64)],
                Entrypoint=["/bin/sh", "-ec", initialization(body).replace("SUBNET", body["subnet"]), "init"],
                Cmd=body["settings"], Healthcheck=dict(Test=["CMD", "gosu", "postgres", "pg_isready", "-U", "postgres"],
                                                      Interval=2_000_000_000, Timeout=2_000_000_000, Retries=30),
                HostConfig=dict(NetworkMode=body["network"], Mounts=mounts, RestartPolicy={"Name": "no"},
                                PublishAllPorts=False, **host("postgres", body["memoryMiB"] << 20)))


def plan(profile, runtime=None):
    try:
        rt = runtime or Docker(profile)
        body = proposal(profile, rt)
        require(rt.inspect(body["container"], missing=True) is None
                and rt.api("GET", "/volumes/" + body["volume"], missing=True) is None, "INSTANCE_NAME_OCCUPIED")
        dns(rt, body)
        return dict(status="PLANNED", planSha256=digest(body), plan=body)
    except (OSError, subprocess.TimeoutExpired):
        return dict(status="RETRY", reason="POSTGRES_UNAVAILABLE")
    except Exception as exc:
        if reason(exc) == "ENGINE_REQUEST_FAILED":
            return dict(status="RETRY", reason=reason(exc))
        return dict(status="HELD", reason=reason(exc))


def dns(rt, body, own=None):
    check_aliases(rt, body["container"], {body["network"]: {"aliases": set(), "ips": set()}}, own)


def volume_proof(rt, body, labels):
    volume = rt.api("GET", "/volumes/" + body["volume"], missing=True)
    if volume is None:
        return None
    require(volume.get("Labels") == labels and volume["Name"] == body["volume"]
            and volume["Driver"] == "local" and not volume.get("Options"), "VOLUME_CREATION_UNPROVEN")
    return {"created": volume["CreatedAt"]}


def owned(doc, req, names):
    from .protections import verify
    host = verify("postgres", req["HostConfig"]["Memory"], doc["HostConfig"])
    cfg = doc["Config"]
    require(not doc["State"].get("Paused") and doc["State"]["Status"] != "paused", "POSTGRES_PAUSED")
    require(matches(SHA, doc["Id"]) and doc["Name"].lstrip("/") in names and doc["Image"] == req["Image"]
            and req["Labels"].items() <= (cfg.get("Labels") or {}).items()
            and cfg["Entrypoint"] == req["Entrypoint"] and cfg["Cmd"] == req["Cmd"]
            and set(req["Env"]) <= set(cfg["Env"])
            and host["Memory"] == req["HostConfig"]["Memory"]
            and host.get("MemorySwap") == host["Memory"] and host.get("RestartPolicy", {}).get("Name") == "no"
            and not host.get("PortBindings") and not host.get("PublishAllPorts")
            and any(m["Type"] == "volume" and m["Source"] == req["HostConfig"]["Mounts"][0]["Source"]
                    and m["Target"] == DATA for m in host["Mounts"]), "INSTANCE_CREATION_UNPROVEN")
    return doc


def verify_settings(body, cid):
    # Compare in server units, including WAL, without parsing localized SHOW output.
    expected = pg_capacity.settings(body)
    clauses = []
    for key, value in expected.items():
        if value.endswith("MB"):
            test = f"pg_size_bytes(current_setting('{key}')) = {int(value[:-2]) << 20}"
        elif key == "checkpoint_timeout":
            test = f"setting = '{int(value[:-1])}' AND unit = 's'"
        else:
            test = f"setting = '{value}'"
        clauses.append(f"(name = '{key}' AND {test})")
    query = ("BEGIN READ ONLY; SELECT count(*) FROM pg_catalog.pg_settings WHERE ("
             + " OR ".join(clauses) + ") AND NOT EXISTS "
             "(SELECT FROM pg_catalog.pg_settings WHERE pending_restart); ROLLBACK;")
    result = subprocess.run(local(body, cid) + ["-d", "postgres"], input=query.encode(),
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    require(not result.returncode and result.stdout.strip() == str(len(expected)).encode(),
            "POSTGRES_SETTINGS_DRIFT")


def apply(profile, stamp, runtime=None):
    try:
        rt = runtime or Docker(profile)
        body = proposal(profile, rt)
        require(digest(body) == stamp, "PLAN_CHANGED")
        root = Path(body["journal"]) / ("instance-" + stamp)
        require(not (root / "abandon-intent.json").exists(), "INSTANCE_ABANDONING")
        name = body["container"]
        doc = rt.inspect(name, missing=True)
        if not (root / "create-intent.json").exists():
            require(doc is None, "INSTANCE_NAME_OCCUPIED")
        dns(rt, body, doc and doc["Id"])
        root.mkdir(mode=0o700, exist_ok=True)
        sync_dir(root.parent)
        confirm(root, "plan.json", body)
        claim = "volume-intent.json"
        labels = read(root, claim) if (root / claim).exists() else {
            "ouf.postgres.plan": stamp, "ouf.postgres.creation": secrets.token_hex(32)}
        require(labels["ouf.postgres.plan"] == stamp and matches(SHA, labels["ouf.postgres.creation"]),
                "VOLUME_CREATION_UNPROVEN")
        password(root, create=True)
        volume = reconcile(root, "volume", labels, lambda: volume_proof(rt, body, labels),
                           lambda: rt.api("POST", "/volumes/create", dict(Name=body["volume"], Driver="local",
                                                                         Labels=labels)))
        req = request(body, root, labels)

        def guard(cid=None):
            require(proposal(profile, rt) == body, "PLAN_CHANGED")
            dns(rt, body, cid)
            require(volume_proof(rt, body, labels) == volume, "VOLUME_CREATION_UNPROVEN")

        def created():
            current = named_effect(rt, name, "ouf.postgres.plan", stamp, "INSTANCE_CREATION_UNPROVEN")
            return None if current is None else owned(current, req, {name})["Id"]

        def create():
            guard()
            before_effect()
            rt.api("POST", "/containers/create?name=" + name, req)

        cid = reconcile(root, "create", digest(req), created, create, proof="created.json")
        guard(cid)

        def state():
            current = owned(rt.inspect(name), req, {name})
            require(current["Id"] == cid, "INSTANCE_CREATION_UNPROVEN")
            return current["State"]

        def running():
            status = state()
            if status["Running"]:
                return cid
            require(status["Status"] in ("created", "exited"), "POSTGRES_START_UNPROVEN")
            return None

        def initialize():
            reconcile(root, "start", cid, running, lambda: rt.start(cid), proof="started.json", restart=True)
            for _ in range(60):
                status = state()
                require(status["Running"], "POSTGRES_EXITED_REAPPLY_OR_ABANDON")
                if status.get("Health", {}).get("Status") == "healthy":
                    return
                rt.pause()
            raise TimeoutError

        def initialized():
            status = state()
            if not status["Running"] or status.get("Health", {}).get("Status") != "healthy":
                return None
            require(read(root, "start-intent.json") == cid, "START_UNPROVEN")
            confirm(root, "started.json", cid)
            system = system_id(body, cid)
            require(system != body["sourceSystem"], "SAME_POSTGRES_INSTANCE")
            return dict(cid=cid, system=system)

        init = reconcile(root, "initdb", dict(cid=cid, labels=labels), initialized, initialize, restart=True)
        nets = rt.inspect(cid)["NetworkSettings"]["Networks"]
        require(set(nets) == {body["network"]} and nets[body["network"]]["NetworkID"] == body["networkId"],
                "NETWORK_CHANGED")
        guard(cid)
        if body["sourceCid"] is None and body.get("databaseRoles"):
            status = state()
            require(status["Running"] and status["Status"] == "running"
                    and status.get("Health", {}).get("Status") == "healthy", "POSTGRES_NOT_HEALTHY")
            verify_settings(body, cid)
        receipt = dict(body, status="READY", planSha256=stamp, postgresCid=cid, system=init["system"])
        confirm(root, "receipt.json", receipt)
        return receipt
    except (OSError, subprocess.TimeoutExpired):
        return dict(status="RETRY", reason="POSTGRES_NOT_HEALTHY")
    except Exception as exc:
        if reason(exc) in ("POSTGRES_EXITED_REAPPLY_OR_ABANDON", "START_UNCONFIRMED", "ENGINE_REQUEST_FAILED"):
            return dict(status="RETRY", reason=reason(exc))
        return dict(status="HELD", reason=reason(exc))


def abandon(profile, stamp, runtime=None):
    """Retire only our incomplete, never admitted peer. No removal or volume reuse."""
    try:
        require(matches(SHA, stamp), "PLAN_DIGEST_REQUIRED")
        rt = runtime or Docker(profile)
        root = Path(profile["journal"]) / ("instance-" + stamp)
        body = read(root, "plan.json")
        require(digest(body) == stamp and body["operation"] == "postgres-instance"
                and set(profile) == body.keys() - {"operation", "image", "networkId", "sourceSystem", "initSha256",
                                                   "settings", "requestSha256", "previousInstance"}
                and all(body[k] == v for k, v in profile.items() if k != "volume")
                and body["volume"] == profile["volume"] + ("-" + body["previousInstance"] if "previousInstance" in body else ""),
                "PLAN_CHANGED")
        require(not (root / "receipt.json").exists() and not any(root.glob("*.bootstrap.json")),
                "INSTANCE_ALREADY_ADMITTED")
        if (root / "abandoned.json").exists():
            return read(root, "abandoned.json")
        labels = read(root, "volume-intent.json")
        req = request(body, root, labels)
        require(labels["ouf.postgres.plan"] == stamp, "VOLUME_CREATION_UNPROVEN")
        volume = volume_proof(rt, body, labels)
        require(volume is not None, "REAPPLY_INSTANCE_FIRST")
        confirm(root, "volume.json", volume)
        name, retained = body["container"], "abandoned-" + stamp
        result = dict(status="ABANDONED", planSha256=stamp, volume=body["volume"])
        if (root / "create-intent.json").exists():
            require(read(root, "create-intent.json") == digest(req), "INSTANCE_CREATION_UNPROVEN")
            doc = rt.inspect(name, missing=True) or rt.inspect(retained, missing=True)
            require(doc is not None, "REAPPLY_INSTANCE_FIRST")
            cid = owned(doc, req, {name, retained})["Id"]
            require(cid != body["sourceCid"], "INSTANCE_CREATION_UNPROVEN")
            parked = rt.inspect(retained, missing=True)
            require(parked is None or parked["Id"] == cid, "CUSTODY_NAME_OCCUPIED")
            confirm(root, "created.json", cid)
            result.update(postgresCid=cid, retained=retained)
        else:
            require(rt.inspect(name, missing=True) is None, "INSTANCE_NAME_OCCUPIED")
        confirm(root, "abandon-intent.json", result)
        if "postgresCid" in result:
            def verify(current):
                require(current["Id"] == cid, "INSTANCE_CREATION_UNPROVEN")
                return owned(current, req, {name, retained})

            park(rt, cid, retained, {body["network"]: {"NetworkID": body["networkId"]}}, verify=verify)
            verify(rt.inspect(retained))
            require(rt.inspect(name, missing=True) is None, "INSTANCE_NAME_OCCUPIED")
        confirm(root, "abandoned.json", result)
        return result
    except Exception as exc:
        return dict(status="HELD", reason=reason(exc))


def approved(p):
    stamp = p["instanceSha256"]
    require(matches(SHA, stamp), "INSTANCE_RECEIPT_MISMATCH")
    root = Path(p["journal"]) / ("instance-" + stamp)
    body, result = read(root, "plan.json"), read(root, "receipt.json")
    require(digest(body) == stamp and body["operation"] == "postgres-instance"
            and matches(SHA, result["postgresCid"])
            and result == dict(body, status="READY", planSha256=stamp,
                               postgresCid=result["postgresCid"], system=result["system"]), "INSTANCE_RECEIPT_MISMATCH")
    require(result["system"] != result["sourceSystem"] and result["postgresCid"] != body["sourceCid"],
            "SAME_POSTGRES_INSTANCE")
    return result


def cli(plan_fn, apply_fn, abandon_fn=None):
    parser = argparse.ArgumentParser()
    commands = {"apply": apply_fn}
    if abandon_fn:
        commands["abandon"] = abandon_fn
    parser.add_argument("phase", choices=("plan", *commands))
    parser.add_argument("profile", type=Path)
    parser.add_argument("--approved")
    args = parser.parse_args()
    try:
        profile = json.loads(args.profile.read_bytes())
        result = plan_fn(profile) if args.phase == "plan" else commands[args.phase](profile, args.approved)
    except Exception as exc:
        result = {"status": "HELD", "reason": reason(exc)}
    if result.get("reason"):
        from .messages import explain
        result = dict(result, **explain(result["reason"]))
    print(json.dumps(result, sort_keys=True))
    return 75 if result["status"] == "RETRY" else int(result["status"] == "HELD")


if __name__ == "__main__":
    raise SystemExit(cli(plan, apply, abandon))
