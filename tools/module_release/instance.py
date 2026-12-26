"""Plan or reconcile a fresh PostgreSQL 17 peer under the installation lock."""
import argparse
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import secrets
import subprocess

from .contract import SHA, digest, matches, require
from .docker import Docker
from .operation import confirm, read, reason, record, sync_dir

DATA = "/var/lib/postgresql/data"
# Do not run image-specific init scripts against template1. initdb refuses a
# nonempty directory. A partial initialization is never retried in place.
INIT = """set -eu
if [ ! -f "$PGDATA/.initialized" ]; then
  chown postgres:postgres "$PGDATA"
  gosu postgres sh -ec 'cat | initdb -D "$PGDATA" --pwfile=/dev/stdin --auth-local=peer --auth-host=scram-sha-256' < /run/admin-password
  printf '%s\\n' 'local all postgres peer' 'host all postgres all reject' 'hostssl all all SUBNET scram-sha-256' > "$PGDATA/pg_hba.conf"
  touch "$PGDATA/.initialized"
fi
exec gosu postgres postgres "$@"
"""


def password(root, *, create=False):
    path = root / "password"
    if create and not path.exists():
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
            stream.write(secrets.token_hex(32).encode())
            stream.flush()
            os.fsync(stream.fileno())
        sync_dir(root)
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
    require(not result.returncode and matches(r"[1-9][0-9]*", value), "POSTGRES_17_IDENTITY_REQUIRED")
    return value


def proposal(p, rt):
    require(set(p) == {"journal", "dockerSocket", "sourceCid", "container", "volume", "network", "subnet",
                       "memoryMiB", "sharedBuffersMiB", "maxConnections", "certFile", "keyFile"}
            and all(matches(r"[a-z][a-z0-9_.-]{1,62}", p[k]) for k in ("container", "volume", "network"))
            and matches(SHA, p["sourceCid"]) and str(IPv4Network(p["subnet"])) == p["subnet"]
            and all(type(p[k]) is int for k in ("memoryMiB", "sharedBuffersMiB", "maxConnections"))
            and 16 <= p["sharedBuffersMiB"] <= p["memoryMiB"] // 2 and 5 <= p["maxConnections"] <= 10000
            and all(Path(p[k]).is_absolute() and ".." not in Path(p[k]).parts
                    for k in ("journal", "certFile", "keyFile"))
            and p["dockerSocket"].startswith("/") and Path(p["journal"]).is_dir()
            and all(Path(p[k]).is_file() for k in ("certFile", "keyFile")), "INVALID_INSTANCE_PROFILE")
    src = rt.inspect(p["sourceCid"])
    net = rt.api("GET", "/networks/" + p["network"])
    require(src["Id"] == p["sourceCid"] and src["State"]["Running"]
            and matches("sha256:" + SHA, src["Image"]), "POSTGRES_CHANGED")
    require(net["Name"] == p["network"] and net["Driver"] == "bridge" and matches(SHA, net["Id"])
            and [c["Subnet"] for c in net["IPAM"]["Config"] if ":" not in c["Subnet"]] == [p["subnet"]],
            "NETWORK_CHANGED")
    body = dict(p, operation="postgres-instance", image=src["Image"], networkId=net["Id"],
                sourceSystem=system_id(p, src["Id"]), initSha256=digest(INIT),
                settings=["-c", "listen_addresses=*", "-c", "ssl=on", "-c", "ssl_cert_file=/run/server.crt",
                          "-c", "ssl_key_file=/run/server.key", "-c", "password_encryption=scram-sha-256",
                          "-c", f"shared_buffers={p['sharedBuffersMiB']}MB", "-c", f"max_connections={p['maxConnections']}"])
    body["requestSha256"] = digest(request(body, Path("/journal"), {}))
    return body


def request(body, root, labels):
    mounts = [{"Type": "volume", "Source": body["volume"], "Target": DATA, "VolumeOptions": {"NoCopy": True}}]
    for src, name in ((root / "password", "admin-password"), (body["certFile"], "server.crt"),
                      (body["keyFile"], "server.key")):
        mounts.append(dict(Type="bind", Source=str(src), Target="/run/" + name, ReadOnly=True))
    return dict(Image=body["image"], Labels=labels, Env=["PGDATA=" + DATA],
                Entrypoint=["/bin/sh", "-ec", INIT.replace("SUBNET", body["subnet"]), "init"],
                Cmd=body["settings"], Healthcheck=dict(Test=["CMD", "gosu", "postgres", "pg_isready", "-U", "postgres"],
                                                      Interval=2_000_000_000, Timeout=2_000_000_000, Retries=30),
                HostConfig=dict(NetworkMode=body["network"], Mounts=mounts, Memory=body["memoryMiB"] << 20,
                                PublishAllPorts=False, LogConfig={"Type": "none"}))


def plan(profile, runtime=None):
    try:
        rt = runtime or Docker(profile)
        body = proposal(profile, rt)
        require(rt.inspect(body["container"], missing=True) is None
                and rt.api("GET", "/volumes/" + body["volume"], missing=True) is None, "INSTANCE_NAME_OCCUPIED")
        return dict(status="PLANNED", planSha256=digest(body), plan=body)
    except Exception as exc:
        return dict(status="HELD", reason=reason(exc))


def apply(profile, stamp, runtime=None):
    try:
        rt = runtime or Docker(profile)
        body = proposal(profile, rt)
        require(digest(body) == stamp, "PLAN_CHANGED")
        root = Path(body["journal"]) / ("instance-" + stamp)
        name = body["container"]
        doc = rt.inspect(name, missing=True)
        volume = rt.api("GET", "/volumes/" + body["volume"], missing=True)
        claim = "volume-intent.json"
        if not (root / claim).exists():
            require(doc is None and volume is None, "INSTANCE_NAME_OCCUPIED")
            root.mkdir(mode=0o700, exist_ok=True)
            sync_dir(root.parent)
            confirm(root, "plan.json", body)
            password(root, create=True)
            record(root, claim, {"ouf.postgres.plan": stamp, "ouf.postgres.creation": secrets.token_hex(32)})
            volume = rt.api("POST", "/volumes/create", dict(Name=body["volume"], Driver="local",
                                                           Labels=read(root, claim)))
        require(read(root, "plan.json") == body, "PLAN_CHANGED")
        labels = read(root, claim)
        require(volume and volume["Labels"] == labels and volume["Name"] == body["volume"]
                and volume["Driver"] == "local" and not volume.get("Options"), "VOLUME_CREATION_UNPROVEN")
        confirm(root, "volume.json", {"created": volume["CreatedAt"]})
        password(root)
        req = request(body, root, labels)
        claim = "create-intent.json"
        if not (root / claim).exists():
            require(proposal(profile, rt) == body, "PLAN_CHANGED")
            require(doc is None, "INSTANCE_NAME_OCCUPIED")
            record(root, claim, digest(req))
            cid = rt.api("POST", "/containers/create?name=" + name, req)["Id"]
            doc = rt.inspect(cid)
        require(read(root, claim) == digest(req) and doc and matches(SHA, doc["Id"])
                and doc["Name"] == "/" + name and doc["Image"] == body["image"]
                and labels.items() <= doc["Config"]["Labels"].items()
                and doc["HostConfig"]["Memory"] == req["HostConfig"]["Memory"]
                and not doc["HostConfig"].get("PortBindings") and not doc["HostConfig"].get("PublishAllPorts"),
                "INSTANCE_CREATION_UNPROVEN")
        # Docker can implicitly create a missing named volume at container CREATE.
        # Re-read it before START, including after a lost response.
        current = rt.api("GET", "/volumes/" + body["volume"], missing=True)
        require(current and current["Labels"] == labels and current["CreatedAt"] == volume["CreatedAt"]
                and any(m["Type"] == "volume" and m["Source"] == body["volume"] and m["Target"] == DATA
                        for m in doc["HostConfig"]["Mounts"]), "VOLUME_CREATION_UNPROVEN")
        cid = doc["Id"]
        confirm(root, "created.json", cid)
        if doc["State"]["Status"] == "created" and not (root / "start-intent.json").exists():
            require(proposal(profile, rt) == body, "PLAN_CHANGED")
            record(root, "start-intent.json", cid)
            rt.start(cid)
        require(read(root, "start-intent.json") == cid, "START_UNPROVEN")
        for _ in range(60):
            doc = rt.inspect(cid)
            require(doc["State"]["Running"], "POSTGRES_START_UNPROVEN")
            if doc["State"].get("Health", {}).get("Status") == "healthy":
                break
            rt.pause()
        else:
            return dict(status="RETRY", reason="POSTGRES_NOT_HEALTHY")
        nets = doc["NetworkSettings"]["Networks"]
        require(set(nets) == {body["network"]} and nets[body["network"]]["NetworkID"] == body["networkId"],
                "NETWORK_CHANGED")
        system = system_id(body, cid)
        require(system_id(body, body["sourceCid"]) == body["sourceSystem"], "ORIGIN_CHANGED")
        require(system != body["sourceSystem"], "SAME_POSTGRES_INSTANCE")
        receipt = dict(body, status="READY", planSha256=stamp, postgresCid=cid, system=system)
        confirm(root, "receipt.json", receipt)
        return receipt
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


def cli(plan_fn, apply_fn):
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("plan", "apply"))
    parser.add_argument("profile", type=Path)
    parser.add_argument("--approved")
    args = parser.parse_args()
    try:
        profile = json.loads(args.profile.read_bytes())
        result = plan_fn(profile) if args.phase == "plan" else apply_fn(profile, args.approved)
    except Exception as exc:
        result = {"status": "HELD", "reason": reason(exc)}
    print(json.dumps(result, sort_keys=True))
    return 75 if result["status"] == "RETRY" else int(result["status"] == "HELD")


if __name__ == "__main__":
    raise SystemExit(cli(plan, apply))
