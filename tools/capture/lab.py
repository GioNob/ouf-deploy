"""Opt-in replay on a disposable Linux worker. No existing container is a target."""
from contextlib import contextmanager
import re
import secrets
import subprocess
import time

from .contract import canonical, read_json, require
from .live import load, normal, realm_export


def resources(gateway):
    for kind, group in gateway.items():
        for key, body in group.items():
            require(re.fullmatch(r"[a-zA-Z0-9_.-]+", kind) and
                    re.fullmatch(r"[a-zA-Z0-9_./@-]+", key), "RESOURCE_ID")
            yield kind, key, canonical(body)


def compare_replay(data, realms, gateway):
    for name, actual in (("gateway", gateway), ("keycloak", realms)):
        require(canonical(normal(name, data[name])) == canonical(normal(name, actual)),
                "Ripristino diverso: " + name)


def docker(*args, raw=None, stream=None):
    return subprocess.run(["docker", *args], input=raw,
                          stdin=stream if stream else (None if raw is not None else subprocess.DEVNULL),
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=1800).stdout


@contextmanager
def fresh(image, options=(), args=()):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "LOCAL_IMAGE_ID_REQUIRED")
    cid = docker("run", "-d", "--pull=never", "--network=none", "--log-driver=none",
                 *options, image, *args).decode().strip()
    require(re.fullmatch("[0-9a-f]{64}", cid), "LAB_CID")
    try:
        yield cid
    finally:
        docker("rm", "-f", "-v", cid)


def ready(cid, *args):
    for _ in range(90):
        try:
            docker("exec", cid, *args)
            return
        except subprocess.CalledProcessError:
            time.sleep(1)
    require(False, "LAB_NOT_READY")


def postgres(image, dump, inv):
    admin = "restore_" + secrets.token_hex(8)
    with fresh(image, ("-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e", "POSTGRES_USER="+admin,
                       "-e", "POSTGRES_DB=postgres")) as cid:
        ready(cid, "pg_isready", "-U", admin, "-d", "postgres", "-h", "localhost")
        psql = ("psql", "-XAtw", "-v", "ON_ERROR_STOP=1", "-U", admin, "-d", "postgres")
        with dump.open("rb") as stream:
            docker("exec", "-i", cid, *psql, stream=stream)
        rows = docker("exec", cid, *psql, "-c", "SELECT datname FROM pg_database").decode().splitlines()
        expected = {i["name"] for i in inv["items"] if i["kind"] == "database" and i["reason"] == "dump logico"}
        require(expected and expected <= set(rows), "DATABASE_RESTORE_PARTIAL")
        for db in expected:
            found = docker("exec", cid, *psql, "-d", db, "-c",
                           "SELECT nspname FROM pg_namespace").decode().splitlines()
            require(all(r["nspname"] in found for r in inv["live"]["schemas"][db]
                        if not r["nspname"].startswith("pg_")), "SCHEMA_RESTORE_PARTIAL")


        iam = inv["live"]["keycloak"]
        if iam.get("mode") == "postgres":
            for path, n in iam["tables"].items():
                db, schema, table = path.split("/")
                require(db in expected and all(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", x)
                                               for x in (schema, table)), "IAM_TABLE")
                rows = docker("exec", cid, *psql, "-d", db, "-c", f'SELECT count(*) FROM "{schema}"."{table}"')
                require(int(rows) == n, "IAM_ROWS_CHANGED")


def keycloak(image, kc, realms, target=None):
    require(re.fullmatch(r"/[A-Za-z0-9_./-]+", kc), "LAB_KC_PATH")
    mount = ()
    if target is not None:
        require(target.is_absolute() and target.resolve(strict=True) == target and target.is_dir()
                and not any(target.iterdir()) and "," not in str(target), "EMPTY_IAM_DATA_REQUIRED")
        mount = ("--mount", "type=bind,src=" + str(target) + ",dst=/opt/keycloak/data")
    with fresh(image, (*mount, "--entrypoint", "sh", "--tmpfs", "/tmp:rw,mode=1777"),
               ("-c", "sleep 3600")) as cid:
        docker("exec", "-i", cid, "sh", "-c", "umask 077; cat >/tmp/import.json",
               raw=canonical(list(realms.values())))
        docker("exec", cid, kc, "import", "--file", "/tmp/import.json", "--override", "true")
        docker("exec", cid, kc, "export", "--file", "/tmp/export.json", "--users", "realm_file")
        result = load(docker("exec", cid, "cat", "/tmp/export.json"))
        return {r["realm"]: realm_export(r) for r in result}


def restore_iam(inv, target=None):
    binding = inv["live"]["keycloak"]
    require(binding["mode"] == "iam-data", "IAM_EXPORT_REQUIRED")
    realms = inv["iamExport"]
    restored = keycloak(binding["image"], "/opt/keycloak/bin/kc.sh", realms, target)

    def access(rows):
        return {name: dict(clients=sorted(c["clientId"] for c in r["clients"]),
                           users={u["username"]: normal("keycloak", {k: u.get(k) for k in
                                  ("enabled", "realmRoles", "clientRoles", "groups")})
                                  for u in r.get("users", [])}) for name, r in rows.items()}

    require(access(realms) == access(restored), "IAM_RESTORE_CHANGED")


def gateway(image, prefix, data):
    with fresh(image, ("--entrypoint", "etcd"), ("--data-dir=/tmp/member",)) as cid:
        ready(cid, "etcdctl", "endpoint", "health")
        for kind, key, body in resources(data):
            docker("exec", "-i", cid, "etcdctl", "put", prefix + kind + "/" + key, raw=body)
        from .live import etcd
        class Local:
            @staticmethod
            def read(*args):
                return docker("exec", cid, "etcdctl", "get", prefix, "--prefix", "-w", "json")
        return etcd(Local(), cid, prefix)


def replay(opened, cfg):
    inv = read_json(opened["docker-inventory"])
    lab = cfg["survey"]["lab"]
    require(inv["run"] == cfg["survey"]["run"], "OTHER_RUN")
    postgres(lab["postgres"], opened["postgres"], inv)
    if "etcd" in opened:
        with fresh(lab["etcd"], ("--entrypoint", "etcd",
                   "--mount", "type=bind,readonly,src="+str(opened["etcd"])+",dst=/snapshot"),
                   ("--data-dir=/tmp/member",)) as cid:
            docker("exec", cid, "etcdutl", "snapshot", "restore", "/snapshot", "--data-dir=/tmp/restored")
    data = inv["live"]
    routes = gateway(lab["etcd"], cfg["survey"]["gatewayPrefix"], data["gateway"])
    if data["keycloak"].get("mode") == "iam-data":
        restore_iam(inv)
        require(normal("gateway", data["gateway"]) == normal("gateway", routes), "GATEWAY_RESTORE_CHANGED")
    elif data["keycloak"].get("mode") == "postgres":
        require(normal("gateway", data["gateway"]) == normal("gateway", routes), "GATEWAY_RESTORE_CHANGED")
    else:
        realms = keycloak(lab["keycloak"], lab["kc"], data["keycloak"])
        compare_replay(data, realms, routes)
