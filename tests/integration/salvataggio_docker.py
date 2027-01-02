"""Offline test. Only site-specific probes outside the four services use fixtures."""
from contextlib import ExitStack
import base64
import json
import os
from pathlib import Path
import subprocess
import shutil
import sys
import tarfile
import tempfile
import time
from unittest.mock import patch
import urllib.request
import uuid

sys.path.insert(0, str(Path.cwd() / "tools"))
from capture import live, proposal, survey, sources, transfer
from capture.lab import resources, restore_iam
from capture.apply import apply, changes, pack_files
from capture.contract import Held, digest_file, canonical, profile, read_json, registry
from capture.host import Host
from capture.plan import make_plan
from capture.verify import open_verified


def run(*args, data=None):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=180).stdout


def docker(*args, data=None):
    return run("docker", "--host", "unix:///run/docker.sock", *args, data=data)


def wait(check):
    for _ in range(120):
        try:
            if check():
                return
        except (OSError, ValueError, subprocess.CalledProcessError):
            pass
        time.sleep(2)
    for cid in docker("ps", "-aq").split():
        state = docker("inspect", "-f", "{{.Name}} {{.State.Status}}", cid.decode())
        print(state.decode().strip(), flush=True)
    raise RuntimeError("timeout " + check.__name__)


def main(pg, kc, kv, gw):
    if docker("ps", "-aq").strip() or docker("volume", "ls", "-q").strip():
        raise SystemExit("Require a dedicated empty engine")
    for image in (pg, kc, kv, gw):
        if image.startswith("-"):
            raise ValueError("invalid image")
        docker("image", "inspect", image)
    name = "lab" + uuid.uuid4().hex[:12]
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/root")))
        docker("network", "create", "--internal", name)
        stack.callback(docker, "network", "rm", name)

        def start(alias, image, opts=(), cmd=()):
            cid = docker("run", "--pull=never", "-d", "--name", name + alias, "--network", name,
                         "--network-alias", alias, *opts, image, *cmd).decode().strip()
            stack.callback(docker, "rm", "-fv", cid)

        def sql(alias, query, db="iam"):
            return docker("exec", name + alias, "psql", "-XAtw", "-U", "postgres", "-d", db,
                          "-v", "ON_ERROR_STOP=1", "-c", query).strip()

        def etcd(alias, *args, data=None):
            return docker("exec", "-i", name + alias, "etcdctl", *args, data=data)

        def request(alias, port, path):
            ip = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                        name + alias).decode().strip()
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                    f"http://{ip}:{port}{path}", timeout=3) as response:
                return json.load(response)

        def services(suffix):
            start("pg"+suffix, pg, ["-e", "POSTGRES_HOST_AUTH_METHOD=trust", "-e",
                "POSTGRES_USER=" + ("bootstrap" if suffix else "postgres")])
            store = root / ("store" + suffix)
            store.mkdir()
            start("kv"+suffix, kv, ["-v", str(store)+":/data", "--entrypoint", "etcd"], [
                "--data-dir=/data",
                "--listen-client-urls=http://0.0.0.0:2379", "--advertise-client-urls=http://localhost:2379"])
            wait(lambda: docker("exec", name+"pg"+suffix, "pg_isready", "-h", "127.0.0.1"))
            wait(lambda: etcd("kv"+suffix, "endpoint", "health") is not None)

        def applications(suffix):
            opts = ["-e", "KC_DB=postgres", "-e", "KC_DB_URL=jdbc:postgresql://pg"+suffix+":5432/iam",
                    "-e", "KC_DB_USERNAME=postgres", "-e", "KC_DB_PASSWORD=fixture"]
            cmd = ["start-dev"]
            if not suffix:
                opts += ["-v", str(realm)+":/opt/keycloak/data/import/lab-realm.json:ro"]
                cmd.append("--import-realm")
            start("kc"+suffix, kc, opts, cmd)
            wait(lambda: request("kc"+suffix, 8080, "/realms/lab/.well-known/openid-configuration"))
            conf = root / ("apisix"+suffix+".yaml")
            conf.write_text("deployment:\n  role: traditional\n  role_traditional:\n"
                            "    config_provider: etcd\n  admin:\n    admin_key:\n"
                            # Without a key APISIX writes a new one into this read-only file.
                            "      - name: admin\n        key: fixture-admin-key\n        role: admin\n"
                            "  etcd:\n    host:\n      - http://kv"+suffix+
                            ":2379\n    prefix: /apisix\n")
            conf.chmod(0o644)
            start("gw"+suffix, gw, ["-v", str(conf)+":/usr/local/apisix/conf/config.yaml:ro"])
            wait(lambda: request("gw"+suffix, 9080, "/lab") == {"fixture": True})

        services("")
        sql("pg", "CREATE DATABASE iam", "postgres")
        sql("pg", "CREATE DATABASE app", "postgres")
        sql("pg", "CREATE TABLE human(id integer primary key, verdict text); "
                  "INSERT INTO human VALUES (1,'approved')", "app")
        for family in ("mcp", "semantic"):
            sql("pg", f"CREATE TABLE lab_{family}(id int); INSERT INTO lab_{family} VALUES (1)", "postgres")
        sql("pg", "CREATE TABLE lab_rows(id int primary key, v text); "
                  "INSERT INTO lab_rows VALUES (1,'one'),(2,'two')")
        realm = root / "realm.json"
        realm.write_bytes(canonical(dict(realm="lab", enabled=True,
            roles={"realm": [{"name": "reviewer"}]},
            users=[{"username": "reviewer", "enabled": True, "realmRoles": ["reviewer"]}], clients=[
            dict(clientId="lab-web", enabled=True, publicClient=True, redirectUris=["/fixture"])])))
        realm.chmod(0o644)
        route = dict(id="demo", uri="/lab", plugins={"mocking": {"response_example": '{"fixture":true}',
                                                               "response_status": 200}})
        etcd("kv", "put", "/apisix/routes/demo", data=canonical(route))
        etcd("kv", "put", "/outside/item", data=b"fixture")
        applications("")
        queries = ["SELECT client_id FROM client ORDER BY 1", "SELECT * FROM lab_rows ORDER BY 1"]
        before = [sql("pg", q) for q in queries]
        assert b"lab-web" in before[0] and before[1] == b"1|one\n2|two"
        source = root / "fixture"
        source.mkdir()
        journal = source / "journal"
        journal.mkdir()
        rules = [["table", "postgres/public/lab_"+family, "configurazione", family] for family in ("mcp", "semantic")]
        rules.extend([["file", str(journal / "*"), "prova", "rilasci"],
                      ["file", str(realm), "configurazione", "profili"],
                      ["file", str(root/"apisix.yaml"), "configurazione", "proxy"]])
        for family in sorted(survey.FILE_REQUIRED):
            path = source / (family + ".json")
            path.write_bytes(canonical({"routes": [route]} if family == "gateway-file" else {"fixture": True}))
            rules.append(["file", str(path), "prova" if family in ("approvazioni", "rilasci")
                          else "configurazione", family])
        identity = root / "identity"
        run("age-keygen", "-o", identity)
        recipient = run("age-keygen", "-y", identity).decode().strip()
        # Ephemeral lab containers have only generated build caches, sockets and access logs here.
        omissions = {"file " + str(identity): "D072"}
        for alias in ("kc", "pg", "gw"):
            rules.append(["layer", name + alias, "ricreabile", "laboratorio"])
            omissions["layer " + name + alias] = "Cache, socket e log effimeri della fixture"
        seed = dict(recipients=[recipient], postgres=dict(container=name+"pg", database="postgres", user="postgres"),
                    etcd=dict(container=name+"kv"), custodian="lab", outputRoot=str(root),
                    survey=dict(iamDatabase="iam", roots=[str(source)], gatewayPrefix="/apisix/",
                                destination={"mode": "local"}, rules=rules,
                                sources={"gateway": [str(source / "gateway-file.json")], "keycloak": [str(realm)]},
                                omissions=omissions,
                                links=[[str(journal / "*.receipt"), "row", "app/public/human", "id"]],
                                denied=[str(identity)], storage={}, proxy={}))
        # Do not read real host files, services, firewall or non-lab control planes.
        for attr, value in [("unit_dirs", ()), ("sudoers", root/"absent")]:
            stack.enter_context(patch.object(Host, attr, value))
        stack.enter_context(patch.object(proposal, "units", return_value=[]))
        stack.enter_context(patch.object(sources, "discover", return_value=[]))
        for attr in ("kernel", "services", "workflows"):
            stack.enter_context(patch.object(live, attr, return_value={"fixture": 1}))
        stack.enter_context(patch.object(live, "command", return_value='{"nftables":[{}]}'))
        stack.enter_context(patch.object(live, "api", return_value={"fixture": 1}))
        for key in ("storage", "proxy"):
            seed["survey"][key] = {"path": "/fixture"}
        draft = proposal.propose(seed)
        assert not draft["proposal"]["decisions"], draft["proposal"]["decisions"]
        path = root / "profile"
        path.write_bytes(canonical(draft))
        folder = Path(draft["outputDir"])
        folder.mkdir(mode=0o700)
        entries = registry()
        cfg = profile(path, entries)
        host = Host(cfg)
        args = (host, cfg, entries, path, "1"*40)
        plan, digest = make_plan(*args)
        assert not plan["reasons"], plan["inventory"]["issues"]
        assert not live.differences({"routes": {"demo": route}},
                                    {"routes": plan["inventory"]["live"]["gateway"]["routes"]})
        approved = root / "approved.txt"
        approved.write_text(plan["inventory"]["report"] + "\nStima byte " + str(plan["estimatedBytes"]) +
                            "\nPiano SHA256 " + digest + "\n", encoding="utf-8")
        sql("pg", "INSERT INTO lab_rows VALUES (3,'three')")
        receipt = journal / "new.receipt"

        def late_copy(plan, sink):
            pack_files(plan, sink)
            if not receipt.exists():
                sql("pg", "INSERT INTO human VALUES (3,'revoked')", "app")
                receipt.write_bytes(canonical({"schema": "ouf.lab.v1", "row": 3}))
        before[1] = sql("pg", queries[1])
        assert before[1] == b"1|one\n2|two\n3|three"
        with patch("capture.apply.pack_files", late_copy):
            doc = apply(*args, digest, approval=approved)
        assert not changes(*args, doc)
        assert doc["custody"] == transfer.SERVER and not doc["complete"]
        # Simulate the second machine only. Exercise the real key, ciphertext and archive checks.
        stack.enter_context(patch.object(Host, "origin", return_value="0" * 64))
        copy = root / "download"
        shutil.copytree(folder, copy)
        pin = digest_file(folder / "manifest.json")
        wrong = root / "wrong"
        run("age-keygen", "-o", wrong)

        def rejected(key):
            try:
                transfer.open_copy(copy, key, "age", pin)
            except Held as exc:
                assert str(exc) == transfer.DOWNLOADED
            else:
                raise AssertionError("invalid copy accepted")
        rejected(wrong)
        part = copy / "postgres.age"
        with part.open("r+b") as f:
            f.truncate(part.stat().st_size - 1)
        rejected(identity)
        shutil.copyfile(folder / part.name, part)
        assert transfer.open_copy(copy, identity, "age", pin)["status"] == transfer.OPENED
        with open_verified(copy, entries, identity) as opened:
            with tarfile.open(opened["host-files"]) as archive:
                assert archive.extractfile(str(receipt).lstrip("/")).read() == receipt.read_bytes()
            inv = read_json(opened["docker-inventory"])
            assert len(inv["etcdExtra"]) == 1
            observed = inv["live"]["gateway"]
            services("2")
            assert not etcd("kv2", "get", "/apisix/", "--prefix").strip()
            docker("exec", "-i", name+"pg2", "psql", "-Xw", "-U", "bootstrap", "-d", "postgres",
                   "-v", "ON_ERROR_STOP=1", data=opened["postgres"].read_bytes())
            pair, = inv["etcdExtra"].values()
            key = base64.b64decode(pair["key"]).decode()
            etcd("kv2", "put", key, data=base64.b64decode(pair["value"]))
            assert etcd("kv2", "get", key, "--print-value-only").strip() == b"fixture"
            for kind, key, body in resources(observed):
                etcd("kv2", "put", "/apisix/"+kind+"/"+key, data=body)
        assert sql("pg2", "SELECT * FROM human ORDER BY 1", "app") == b"1|approved\n3|revoked"
        applications("2")
        assert before == [sql("pg2", q) for q in queries]
        assert observed["routes"]["demo"] == json.loads(
            etcd("kv2", "get", "/apisix/routes/demo", "--print-value-only"))
        # A5 uses an embedded database and must not transfer the H2 signing store.
        original, target = root / "iam-data", root / "restored"
        uid = int(docker("image", "inspect", "-f", "{{.Config.User}}", kc).split(b":")[0])
        for path in (original, target):
            path.mkdir()
            os.chown(path, uid, uid)
        start("embedded", kc, ["-v", str(original)+":"+sources.IAM_PATH,
              "-v", str(realm)+":"+sources.IAM_PATH+"/import/lab-realm.json:ro"], ["start-dev", "--import-realm"])
        wait(lambda: request("embedded", 8080, "/realms/lab/.well-known/openid-configuration"))
        docker("stop", "-t", "45", name+"embedded")
        binding = sources.iam_binding(host.engine_inventory(),
                                      {"keycloak": {"mode": "iam-data", "container": name+"embedded"}})
        exported = sources.export_iam(host, binding)
        assert "lab" in exported and not live.PEM.search(canonical(exported))
        restore_iam(dict(live={"keycloak": binding}, iamExport=exported), target)
        assert list((target / "h2").glob("*.mv.db"))
        print("OK age, PostgreSQL, Keycloak SQL/H2, etcd, APISIX, decisioni")


if __name__ == "__main__":
    os.umask(0o077)
    main(*sys.argv[1:])
