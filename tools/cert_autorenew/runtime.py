"""D-213 Docker TLS endpoints. The coordinator never opens the Docker socket."""
from contextlib import ExitStack
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import ssl
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.cert_autorenew import ack
from tools.cert_autorenew.adapters import atomic, run, save
from tools.cert_autorenew.identity import fingerprint
from tools.site_profile.expiry import read


def require(condition):
    if not condition:
        raise ValueError("Verifica TLS non riuscita")


def docker(inv, *args):
    return run("/usr/bin/docker", "--host", "unix://" + inv["socket"], *args, timeout=90)


def inspect(table, role, *, allow_stopped=False):
    inv = table["inventory"]
    service = inv["docker"][role]
    fmt = ("[{{json .Id}},{{json .Name}},{{json .State.Pid}},"
           "{{json .NetworkSettings.Networks}},{{json .Mounts}}]")
    cid, name, pid, networks, mounts = json.loads(docker(inv, "inspect", "-f", fmt, service["name"]))
    require(name == "/" + service["name"] and re.fullmatch("[a-f0-9]{64}", cid))
    if allow_stopped and pid == 0:
        return None
    net = networks[inv["network"]]
    require(net["NetworkID"] == inv["networkId"] and pid > 0 and net["IPAddress"])
    folder = PurePosixPath(table["rows"][role]["certificate"]).parent
    binds = {m["Destination"]: m["Source"] for m in mounts if m["Type"] == "bind" and not m["RW"]}
    require(binds.get(service["mount"]) == str(folder))
    require(not any(m["Destination"].startswith(service["mount"]+"/") for m in mounts))
    return cid, pid, net["IPAddress"], binds


def exchange(ctx, address, host, role, path):
    with socket.create_connection(address, timeout=3) as raw:
        if role == "postgres":
            raw.sendall(bytes.fromhex("0000000804d2162f"))
            require(raw.recv(1) == b"S")
        with ctx.wrap_socket(raw, server_hostname=host) as channel:
            leaf = hashlib.sha256(channel.getpeercert(binary_form=True)).hexdigest()
            if role == "postgres":
                return leaf
            # A completed write/read also catches late TLS 1.3 client-auth alerts.
            # M8 checks the peer pin before the envelope. No body, token or mandate.
            relay = role in ("authorization", "anonymous")
            method = "POST" if relay else "GET"
            length = "Content-Length: 0\r\n" if relay else ""
            channel.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n{length}Connection: close\r\n\r\n".encode("ascii"))
            with http.client.HTTPResponse(channel) as response:
                response.begin()
                if relay:
                    expected = ((400, "ANALYSIS_REQUEST_ENVELOPE_INVALID") if role == "authorization"
                                else (403, "ANALYSIS_HUMAN_REQUIRED"))
                    require(response.status == expected[0] and json.loads(response.read(4096)).get("code") == expected[1])
                elif role == "m8":
                    require(response.status == 204)
                elif path == "/actuator/health/readiness":
                    require(response.status == 200 and json.loads(response.read(65536))["status"] == "UP")
                elif role in ("public", "iam"):
                    require(response.status == 200)
                else:
                    require(response.status in (200, 204, 404, 405))
            return leaf


def connect(job):
    # Already in the client's netns. Only read the files behind its read-only mounts.
    os.setgroups([])
    os.setgid(job["uid"])
    os.setuid(job["uid"])
    ca = os.read(job["ca"], 65537)
    require(hashlib.sha256(ca).hexdigest() in job["caPins"])
    ctx = ssl.create_default_context(cadata=ca.decode("ascii"))
    def request(role):
        return exchange(ctx, (job["ip"], job["port"]), job["host"], role, job["path"])
    if job["role"] == "authorization":
        require(request("anonymous") == job["receiver"])
    if "cert" in job:
        with open(job["cert"], "rb") as cert:
            pinned = Path(f"/proc/self/fd/{cert.fileno()}")
            ctx.load_cert_chain(pinned, job["key"], password="")
            sent = fingerprint(pinned)
    observed = request(job["role"])
    if job["role"] == "authorization":
        require(observed == job["receiver"])
        return sent
    return observed


def module_ready(service, pid):
    from tools.module_release.docker import Docker
    config = service["readiness"]
    rt = Docker(dict(nsenter="/usr/bin/nsenter", readiness=config))
    status, body = rt.probe({"State": {"Pid": pid}})
    require(status in config["acceptStatus"])
    if "jsonStatus" in config:
        require(json.loads(body)["status"] == config["jsonStatus"])


def probe(table, role):
    inv, rows = table["inventory"], table["rows"]
    client = rows[role]["verify"]
    peer = "m8" if role == "authorization" else role
    identity = role if role == "authorization" else client
    _, pid, _, binds = inspect(table, client)
    _, peer_pid, ip, _ = inspect(table, peer)
    service = inv["docker"][peer]
    if peer == "mcp":
        module_ready(service, peer_pid)
    files = rows[identity]["files"]
    mount = inv["docker"][client]["mount"]
    require(Path(files[0]["path"]).parent == Path(binds[mount]))
    path = {"public": "/.well-known/oauth-protected-resource",
            "iam": "/realms/"+inv["realm"]+"/.well-known/openid-configuration",
            "gateway": "/", "m8": "/health/ready", "mcp": "/",
            "authorization": "/internal/analysis-batch/v1/revoke"}.get(role, "/actuator/health/readiness")
    job = dict(role=role, peer=peer, host=rows[peer]["names"][0], ip=ip, port=service["port"],
               uid=files[0]["uid"], caPins=inv.get("caPins", [inv["caSha256"]]), path=path)
    # Pin the live mount before dropping privileges. No key bytes in argv, stdin or stdout.
    with ExitStack() as stack:
        net = stack.enter_context(open(f"/proc/{pid}/ns/net", "rb"))
        root = Path(f"/proc/{pid}/root")
        directory = os.open(root/mount.lstrip("/"), os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            require(os.path.samestat(os.fstat(directory), os.stat(binds[mount])))
            base = Path(f"/proc/self/fd/{directory}")
            trust = mount+"/ca.pem"
            if role not in ("postgres", "iam", "public"):
                job.update(cert=str(base/Path(files[0]["path"]).name), key=str(base/Path(files[1]["path"]).name))
            if role == "authorization":
                job["receiver"] = fingerprint(Path(rows[peer]["certificate"]))
            if role in ("postgres", "iam", "public"):
                trust = "/home/onboarding/.postgresql/root.crt" if role == "postgres" else "/trust/ca.pem"
                require(binds[trust] == rows[role]["chain"])
            ca = stack.enter_context((root/trust.lstrip("/")).open("rb"))
            expected_ca = binds.get(trust, str(Path(binds[mount])/"ca.pem"))
            require(os.path.samestat(os.fstat(ca.fileno()), os.stat(expected_ca)))
            job["ca"] = ca.fileno()
            return subprocess.run(["/usr/bin/nsenter", "--net=/proc/self/fd/"+str(net.fileno()),
                                   sys.executable, "-I", "-B", __file__, "connect"],
                                  input=json.dumps(job).encode(), pass_fds=(directory, net.fileno(), ca.fileno()),
                                  check=True, timeout=12, capture_output=True).stdout.decode().strip()
        finally:
            os.close(directory)


def ready(table, role, seconds=100):
    expected = fingerprint(Path(table["rows"][role]["certificate"]))
    deadline = time.monotonic() + seconds
    while True:
        try:
            if probe(table, role) == expected:
                return expected
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            pass
        if time.monotonic() >= deadline:
            raise TimeoutError
        time.sleep(1)


def update_apisix(row, role):
    import yaml
    leaf, key = (Path(f["path"]) for f in row["files"])
    path = leaf.parent/"apisix.yaml"
    require(not path.is_symlink())
    doc = yaml.safe_load(path.read_bytes())
    listener, = doc["ssls"]
    require(listener["id"] == role and listener["snis"] == row["names"])
    if role == "gateway":
        listener["client"]["ca"] = (leaf.parent/"ca.pem").read_text("ascii")
    listener.update(cert=leaf.read_text("ascii"), key=key.read_text("ascii"))
    raw = (yaml.safe_dump(doc)+"#END\n").encode()
    if path.read_bytes() != raw:
        atomic(path, raw, row["files"][0]["uid"])


def publish_listener(table, cid):
    """Keep the live private listener in etcd in sync with the managed pair."""
    import yaml
    inv = table["inventory"]
    row = table["rows"]["gateway"]
    folder = Path(row["certificate"]).parent
    deployment = yaml.safe_load(read(folder/"config.yaml"))["deployment"]
    if deployment["role"] != "traditional":
        return
    listener, = yaml.safe_load(read(folder/"apisix.yaml"))["ssls"]
    require(listener["id"] == "gateway" and listener["snis"] == row["names"])
    for field, spec in zip(("cert", "key"), row["files"], strict=True):
        require(listener[field].encode("ascii") == read(Path(spec["path"])))
    require(listener["client"]["ca"].encode("ascii") == read(folder/"ca.pem"))
    admin = deployment["admin"]["admin_listen"]
    cfg = dict(container=inv["docker"]["gateway"]["name"], dockerSocket=inv["socket"],
               keyFile=str(Path(inv["root"])/"servizi/admin"), host=admin["ip"], port=admin["port"])
    tools = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(tools/"privileged_executor"), str(tools)]
    try:
        from gateway_admin import connect
    finally:
        del sys.path[:2]
    with connect(dict(cfg, adminPath="/apisix/admin")) as (client, identity):
        require(identity["cid"] == cid)
        path = client.base+"/ssls/gateway"
        def current():
            status, body = client._request("GET", path)
            if status == 404:
                return None
            if status >= 500:
                raise TimeoutError
            require(status == 200)
            result = json.loads(body)["value"]
            require(result["snis"] == listener["snis"] and str(result["id"]) == "gateway")
            return result
        live = current()
        if not live or live["cert"] != listener["cert"] or live.get("client") != listener["client"]:
            status, _ = client._request("PUT", path, listener)
            if status >= 500:
                raise TimeoutError
            require(status in (200, 201))
            live = current()
            require(live and live["cert"] == listener["cert"] and live["client"] == listener["client"])


def installed(inv, app, cid):
    stamp = docker(inv, "inspect", "-f", '{{index .Config.Labels "ouf.install.plan"}}', cid).decode().strip()
    require(re.fullmatch("[a-f0-9]{64}", stamp))
    directory = Path(app["journal"])/stamp
    receipt = json.loads(read(directory/"receipt.json"))
    require(receipt["cid"] == cid and receipt["imageId"] == app["imageId"]
            and receipt["planSha256"] == stamp and receipt["status"] == "READY"
            and not (directory/"park-intent.json").exists())


def restart_module(inv, app, cid):
    from tools.module_release import supervised_gate
    from tools.platform_restart import docker as restart

    def observe():
        raw = docker(inv, "inspect", "-f", restart.GATE_INSPECT, cid)
        found, name, status, since, pid, image, entry, cmd = json.loads(raw)
        require(found == cid and name == "/"+app["name"] and image == app["imageId"]
                and status == "running" and pid > 1 and since)
        if "journal" not in app and entry + cmd == app["command"]:
            return (since, pid), "direct"  # Semantic on the first lab boot.
        require(entry == supervised_gate.ENTRY and cmd == app["command"])
        return (since, pid), restart.pid1_state(pid, dict(entrypoint=entry, command=cmd))

    if "journal" in app:
        installed(inv, app, cid)
    previous, state = observe()
    # Never signal a pre-existing gate, including after a lost reply.
    require(state in ("application", "restarting", "direct", "armed", "arming"))
    docker(inv, "restart", "--time", "40", cid)
    current, observed = observe()
    require(current[0] != previous[0])
    if state == "direct":
        require(observed == "direct")
        return
    deadline = time.monotonic()+10
    while observed == "arming" and time.monotonic() < deadline:
        time.sleep(0.1)
        epoch, observed = observe()
        require(epoch == current)
    require(observed == "armed")
    docker(inv, "kill", "--signal=USR1", cid)


def restart_service(table, service):
    inv = table["inventory"]
    cid = inspect(table, service)[0]
    app = inv["docker"][service]
    if "command" in app:
        restart_module(inv, app, cid)
    else:
        docker(inv, "restart", "--time", "40", cid)


def sample(table, role, *, trust_only=False):
    from tools.module_release import supervised_gate
    service = "onboarding" if role == "authorization" else role
    inv, rows = table["inventory"], table["rows"]
    cid, pid, _, binds = inspect(table, service)
    app = inv["docker"][service]
    if "journal" in app:
        installed(inv, app, cid)
    if "command" in app:
        task = Path("/proc")/str(pid)
        gate = dict(entrypoint=supervised_gate.ENTRY, command=app["command"])
        state = supervised_gate.pid1_state(task, gate)
        if state in ("armed", "arming"):
            raise ack.Reload
        if state != "application":
            require("journal" not in app and (task/"cmdline").read_bytes() ==
                    supervised_gate.command_line(app["command"]))
    mount = app["mount"]
    folder = Path(binds[mount])
    files = []
    if not trust_only or service == "postgres":
        for entry in rows[role]["files"]:
            path = Path(entry["path"])
            require(path.parent == folder)
            files.append((path, mount+"/"+path.name))
    if service != "postgres":
        root = Path(inv["root"])
        ca = folder/"ca.pem"
        require(hashlib.sha256(read(ca)).hexdigest() == inv["caSha256"])
        files.append((ca, mount+"/ca.pem"))
        if service in ("gateway", "public"):
            import yaml
            # APISIX copies both files at boot. Its inbound trust is embedded
            # in the listener, separate from the outbound CA file.
            for name in ("config.yaml", "apisix.yaml"):
                files.append((folder/name, mount+"/"+name))
            listener, = yaml.safe_load(read(folder/"apisix.yaml"))["ssls"]
            require(listener["id"] == service and listener["snis"] == rows[service]["names"])
            if service == "gateway":
                require(listener["client"]["ca"].encode("ascii") == read(ca))
        if service == "public" and "/upstream" in binds:
            for entry in rows["gateway"]["files"]:
                path = Path(entry["path"])
                files.append((path, "/upstream/"+path.name))
        if service == "mcp" or "command" in app:
            require(hashlib.sha256(read(root/"ca.pem")).hexdigest() == inv["caSha256"])
        if service == "mcp":
            files.append((root/"ca.pem", "/trust/ca.pem"))
        elif "command" in app:
            home = "onboarding" if service == "onboarding" else "ouf"
            files.append((root/"ca.pem", "/home/"+home+"/.postgresql/root.crt"))
            if service in inv["stores"]:
                store = Path(inv["stores"][service])
                files.append((store, "/storage/"+store.name))
            else:
                files.append((root/"truststore", "/trust/cacerts"))
    raw = docker(inv, "inspect", "-f", ack.FRAME, cid)
    require(json.loads(raw)[2] == pid)
    return ack.epoch(raw, cid, files, postmaster=service == "postgres")


def loaded(table, role, *, trust_only=False):
    service = "onboarding" if role == "authorization" else role
    def restart():
        restart_service(table, service)
        deadline = time.monotonic()+100
        while True:
            try:
                sample(table, role, trust_only=trust_only)
                app = table["inventory"]["docker"].get(service, {})
                if "readiness" in app:
                    module_ready(app, inspect(table, service)[1])
                return
            except (ack.MissingAck, ValueError, FileNotFoundError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1)
    ack.confirm(role, lambda:sample(table, role, trust_only=trust_only), lambda:None, restart)


def reload_service(table, role):
    inv = table["inventory"]
    service = "onboarding" if role == "authorization" else role
    if role == "postgres":
        cid = inspect(table, role)[0]
        docker(inv, "kill", "--signal=HUP", cid)
        try:
            ready(table, role, 10)
        except TimeoutError:
            inspect(table, table["rows"][role]["verify"])
            restart_service(table, role)
            ready(table, role)
        return
    if role in ("gateway", "public"):
        update_apisix(table["rows"][role], role)
    if role == "gateway":
        publish_listener(table, inspect(table, role)[0])
    loaded(table, role)
    ready(table, role)
    if service == "gateway" and "public" in inv["docker"]:
        # A stopped proxy has no old workers. It will mount the new pair at
        # start. Retirement still takes a mandatory sample of every service.
        public = inspect(table, "public", allow_stopped=True)
        if public and "/upstream" in public[3]:
            update_apisix(table["rows"]["public"], "public")
            loaded(table, "public")
            ready(table, "public")


def check_java_trust(inv, service):
    # The same PKCS12 reader is installed with the standalone storage owner.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from stores import check_anchors
    root = Path(inv["root"])
    bundle = read(root/"ca.pem")
    require(hashlib.sha256(bundle).hexdigest() == inv["caSha256"])
    check_anchors(Path(inv["stores"].get(service, root/"truststore")), bundle)


def verify_live(table, role, actual):
    peers = {role, table["rows"][role]["verify"]}
    if role == "authorization":
        peers.add("m8")
    def verify():
        inv = table["inventory"]
        services = {"onboarding" if name == "authorization" else name for name in peers}
        for service in services:
            if service != "mcp" and "command" in inv["docker"].get(service, {}):
                check_java_trust(inv, service)
        require(ready(table, role, 60) == actual)
    ack.quorum({name: lambda name=name: sample(table, name, trust_only=name != role)
                for name in peers}, verify)


def main(path, digest, op, *args):
    data = read(Path(path))
    require(hashlib.sha256(data).hexdigest() == digest)
    table = json.loads(data)
    inv = table["inventory"]
    state = Path("/var/lib")/("ouf-"+inv["generation"]+"-tls")
    tx = {}
    if (state/"giornale.json").exists():
        from tools.cert_autorenew import authority
        log = json.loads(read(state/"giornale.json"))
        inv["caSha256"] = authority.active_pin(log, inv)
        tx = log["items"].get("ca", {})
        phase = tx.get("resume", tx.get("phase"))
        if phase in (authority.TRUST, authority.UNDO, authority.REMOVE, authority.DUAL):
            inv["caPins"] = [tx["dual"], tx["new" if phase == authority.REMOVE else "old"]]
        if op == "trust":
            from tools.cert_autorenew.trust import deploy
            deploy(table, state, log["items"]["ca"], json.loads(read(state/"trust.job")))
            return
    role = args[1] if op == "request" else args[0]
    row = table["rows"][role]
    require(row["adapter"] == "internal" and re.fullmatch("[a-z][a-z0-9-]*", role))
    job, result = state/(role+".challenge"), state/(role+".proof")
    if op == "request":
        name, _, challenge = args
        require(name == "prova-tls-"+row["verify"] and re.fullmatch("[0-9a-f]{32}", challenge))
        save(job, challenge)
        run("systemctl", "start", "ouf-prova-tls@"+role+".service", timeout=300)
        proof = json.loads(read(result))
        require(proof["challenge"] == challenge)
        print(json.dumps(proof))
    elif op == "verify":
        challenge = json.loads(read(job))
        from tools.cert_autorenew.identity import validate
        leaf = Path(row["certificate"])
        actual = validate(row, leaf)
        require(hashlib.sha256(read(Path(row["chain"]))).hexdigest() == inv["caSha256"])
        try:
            loaded(table, role)
            verify_live(table, role, actual)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            save(result, dict(challenge=challenge, status="waiting"))
            return
        save(result, dict(role=role, client=row["verify"], challenge=challenge,
                          leafSha256=actual, ok=True))
    else:
        require(op == "reload")
        reload_service(table, role)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["connect"]:
            print(connect(json.load(sys.stdin)))
        else:
            main(*sys.argv[1:])
    except Exception as error:
        # Where it stopped, never a value: paths, names and replies stay out of the journal.
        where = error.__traceback__
        while where.tb_next and where.tb_next.tb_frame.f_code.co_filename == __file__:
            where = where.tb_next
        print("Posizione runtime.py", where.tb_lineno, type(error).__name__, file=sys.stderr)
        sys.exit(75)
