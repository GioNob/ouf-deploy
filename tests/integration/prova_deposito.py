"""Linux root, motore isolato, immagini gia presenti, busybox-static e openssl.
python3 -B tests/integration/prova_deposito.py IMMAGINE_WEED_452 IMMAGINE_BUSYBOX
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import tempfile
import sys
import subprocess
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.collaudo import readers, storage_network
from tools.module_release import frame, frame_spec
from tools.module_release.docker import Docker
from tools.site_profile import d213, first_site
from tools.storage import generation as g

docker = g.docker
NAME = "ouf-test-" + uuid.uuid4().hex[:12]
NET, PRIVATE = NAME+"-net", NAME+"-s3"


def wait_for(fn):
    for _ in range(60):
        try:
            return fn()
        except (OSError, g.Wait) as problem:
            last = problem
            time.sleep(1)
    out = subprocess.run(["docker", "ps", "-a", "--filter", "name="+NAME, "--format", "{{.Names}} {{.Status}}"],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        if " Exited" in line or line.split()[0] == NAME:
            log = subprocess.run(["docker", "logs", "--tail", "30", line.split()[0]], capture_output=True, text=True)
            out += log.stdout+log.stderr
    raise TimeoutError(f"Deposito non pronto: {last!r}\n{out}")


def prepare(root, image, ident):
    cfg = first_site.storage_profile(root.parent, NAME, "10.231.79.61", image, {}, {"absent": True}, "s3.test")
    cfg.update(subnet="10.231.79.0/24", networkId=ident)
    cfg["renewal"]["network"] = PRIVATE
    g.site.SERVER = dict(cfg["renewal"]["server"], source=root/cfg["configDir"])
    g.site.HOST, g.site.NETWORK, g.site.PORT, g.site.REGION = "s3.test", PRIVATE, 9002, "us-east-1"
    config, data = g.site.SERVER["source"], root/cfg["dataDir"]
    uid = g.site.SERVER["uid"]
    for folder in (config, config/"tls", data):
        folder.mkdir()
        os.chown(folder, uid, uid)
    g.site.CA_NAME, g.site.CA_DAYS, g.site.LEAF_DAYS = "Local test", 30, 2
    g.site.TARGETS = {k: (root/k, uid) for k in ("issuer.key", "ca.pem", "server.pem")}
    g.certs.prepare_pair(root, True)
    for name in ("server.pem", "server.key"):
        g.publish(config/"tls"/name, (root/name).read_bytes(), uid)
    g.publish(config/"filer.toml", b'[leveldb2]\nenabled = true\ndir = "/data/metadata"\n', uid)
    entry = g.identity("test")
    entry["actions"] = ["Admin:"+NAME]
    g.publish(config/"s3.json", g.encode(dict(identities=[entry])), uid)
    return cfg, g.credentials(entry)


def main(weed, light):
    g.check(os.geteuid() == 0, "ROOT_REQUIRED")
    os.umask(0o077)
    g.common.binary(g.BUSYBOX)
    g.common.binary(g.PROXY)
    weed, light = (docker("image", "inspect", "-f", "{{.Id}}", img) for img in (weed, light))
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)/NAME
        root.mkdir()
        ids = {}
        for net, subnet in ((NET, "10.231.78.0/24"), (PRIVATE, "10.231.79.0/24")):
            ids[net] = docker("network", "create", "--internal", "--subnet", subnet, net)
            stack.callback(docker, "network", "rm", ids[net])
        cfg, auth = prepare(root, weed, ids[PRIVATE])
        owner = dict(nonce=uuid.uuid4().hex)
        server = g.launch(cfg, root, owner)
        stack.callback(docker, "rm", "-f", server)
        row = dict(bucket=NAME, knownKey="health/test", label="test",
                   knownSha256=g.sha(g.probe(NAME, "test")))
        wait_for(lambda: g.seed(cfg, auth, row))

        src = readers.Installed.__new__(readers.Installed)
        src.site = dict(dockerSocket="/var/run/docker.sock", postgres=dict(network=NET))
        services = dict(storage=dict(name=NAME, network=PRIVATE, networkId=ids[PRIVATE]))
        src.batch = dict(recovery=dict(services=services))
        engine = Docker(src.site)
        clients = {}
        for i, role in enumerate(("onboarding", "udp", "ingestion", "mcp", "semantic", "udp-acquisition-reader",
                                  "ingestion-acquisition-reader", "iam", "pg", "m8", "gateway", "control", "public"), 20):
            name = NAME+"-"+role
            bindings = {NET: dict(ipv4=f"10.231.78.{i}", aliases=[name])}
            if role in g.ROLES:
                bindings[PRIVATE] = d213.storage_endpoint(cfg, role, name)
            facts = {n: dict(NetworkID=ids[n], ips=[], aliases=[]) for n in bindings}
            endpoints = frame_spec.validate_networks(bindings, facts)
            body = dict(Image=light, Entrypoint=["/bin/sleep"], Cmd=["900"], HostConfig=dict(NetworkMode=NET),
                        NetworkingConfig=dict(EndpointsConfig=endpoints))
            cid = engine.create(name, body)
            stack.callback(docker, "rm", "-f", cid)
            # Simulate a lost CREATE response. Inspect by name before the first start.
            doc = engine.inspect(name)
            g.check(doc["Id"] == cid and doc["State"]["Status"] == "created"
                    and doc["NetworkSettings"]["Networks"].keys() == bindings.keys(), "CREATE_DRIFT")
            engine.start(cid)
            clients[role] = cid
            services[role] = dict(name=name)

        def check():
            if not storage_network.check(src, cfg):
                return False
            for role in g.ROLES:
                pid = engine.inspect(services[role]["name"])["State"]["Pid"]
                result = g.common.run("CLIENT_GET", "/usr/bin/nsenter", "-t", str(pid), "-n", "--",
                                      sys.executable, "-I", "-B", g.CERT/"s3get.py",
                                      cfg["ip"], str(g.site.PORT), g.site.HOST, root/"ca.pem",
                                      g.certs.fingerprint((root/"server.pem").read_bytes()),
                                      g.site.REGION, NAME, row["knownKey"], data=g.encode(auth))
                if json.loads(result.stdout) != dict(http="200", bodySha256=row["knownSha256"], reason=None):
                    return False
            return True

        g.check(wait_for(check), "ISOLATION")
        docker("network", "connect", PRIVATE, clients["mcp"])
        g.check(not check(), "FOREIGN_MEMBER")
        docker("network", "disconnect", PRIVATE, clients["mcp"])

        old = engine.inspect(clients["udp"])
        request = frame.request(old, light)
        docker("stop", old["Id"])
        docker("rename", old["Id"], NAME+"-retained")
        for net in (PRIVATE, NET):
            engine.disconnect(old["Id"], ids[net])
        replacement = engine.create(services["udp"]["name"], request)
        stack.callback(docker, "rm", "-f", replacement)
        frame.check_created_networks(old, engine.inspect(replacement))
        engine.start(replacement)
        frame.check_live_networks(old, engine.inspect(replacement))
        g.check(check(), "RELEASE_DRIFT")
        docker("stop", replacement)
        docker("rename", replacement, NAME+"-parked")
        for net in (PRIVATE, NET):
            engine.disconnect(replacement, ids[net])
        docker("rename", old["Id"], services["udp"]["name"])
        for net in (NET, PRIVATE):
            engine.connect(old["Id"], ids[net], frame.endpoint(old["NetworkSettings"]["Networks"][net]))
        engine.start(old["Id"])
        frame.check_live_networks(old, engine.inspect(old["Id"]))
        docker("stop", server, *clients.values())
        g.check(g.launch(cfg, root, owner) == server, "CID_CHANGED")
        docker("start", *clients.values())
        result = wait_for(lambda: g.request(cfg, auth, "GET", NAME, row["knownKey"]))
        g.check(result == (200, g.probe(NAME, "test")) and wait_for(check), "RESTART_DRIFT")
        # Cold restore of the disposable volume. Keep the original aside and
        # require a fresh directory at the same bind path, including ownership.
        docker("stop", server, *clients.values())
        data = root/cfg["dataDir"]
        original = data.stat().st_ino
        subprocess.run(["cp", "-a", data, root/"copy"], check=True, timeout=60)
        data.rename(root/"original")
        subprocess.run(["cp", "-a", root/"copy", data], check=True, timeout=60)
        g.check(data.stat().st_ino != original, "RESTORE_PATH")
        g.check(g.launch(cfg, root, owner) == server, "RESTORE_CID")
        docker("start", *clients.values())
        result = wait_for(lambda: g.request(cfg, auth, "GET", NAME, row["knownKey"]))
        g.check(result == (200, g.probe(NAME, "test")) and wait_for(check), "RESTORE_DRIFT")
        print("PASS S3 TLS, isolamento, estraneo, rilascio, ritorno, riavvio e ripristino a freddo")


if __name__ == "__main__":
    main(*sys.argv[1:])
