"""D-213 Docker TLS endpoints. The coordinator never opens the Docker socket."""
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import re
import socket
import ssl
import stat
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.analysis_mandate_deploy import clock
from tools.cert_autorenew import ack, flow
from tools.cert_autorenew.adapters import atomic, run, save
from tools.cert_autorenew.identity import fingerprint
from tools.site_profile.expiry import read


@contextmanager
def checking(name, code):
    """Classify at the observation site. Never serialize exception text."""
    try:
        yield
    except (flow.Pending, flow.Blocked, ack.Reload):
        raise
    except ack.Invalid as exc:
        raise flow.failure(name, exc.args[0]) from None
    except ack.MissingAck:
        raise flow.failure(name, "PROCESS") from None
    except PermissionError:
        raise flow.failure(name, "PERMISSION") from None
    except (TimeoutError, subprocess.TimeoutExpired):
        raise flow.failure(name, "TIMEOUT") from None
    except subprocess.CalledProcessError:
        raise flow.failure(name, "DOCKER" if code in ("IDENTITY", "RECEIPT", "EPOCH") else code) from None
    except (ProcessLookupError, FileNotFoundError):
        raise flow.failure(name, "PROCESS" if code in ("PROC", "GATE", "EPOCH", "NAMESPACE") else code) from None
    except OSError:
        raise flow.failure(name, "DOCKER" if code == "RESTART" else code) from None
    except Exception:
        raise flow.failure(name, code) from None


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
    with checking(role, "IDENTITY"):
        cid, name, pid, networks, mounts = json.loads(docker(inv, "inspect", "-f", fmt, service["name"]))
        require(name == "/" + service["name"] and re.fullmatch("[a-f0-9]{64}", cid))
    if pid == 0:
        if allow_stopped:
            return None
        raise flow.failure(role, "STOPPED")
    with checking(role, "NETWORK"):
        net = networks[inv["network"]]
        require(net["NetworkID"] == inv["networkId"] and pid > 1 and net["IPAddress"])
    folder = PurePosixPath(table["rows"][role]["certificate"]).parent
    binds = {m["Destination"]: m["Source"] for m in mounts if m["Type"] == "bind" and not m["RW"]}
    with checking(role, "MOUNT"):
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
                if response.status >= 500 or response.status in (408, 425, 429):
                    raise flow.failure(role, "READINESS")
                if relay:
                    expected = ((400, "ANALYSIS_REQUEST_ENVELOPE_INVALID") if role == "authorization"
                                else (403, "ANALYSIS_HUMAN_REQUIRED"))
                    require(response.status == expected[0] and json.loads(response.read(4096)).get("code") == expected[1])
                elif role == "m8" or role == "mcp" and path == "/health/ready":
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
    if hashlib.sha256(ca).hexdigest() not in job["caPins"]:
        raise flow.failure(job["role"], "CA")
    ctx = ssl.create_default_context(cadata=ca.decode("ascii"))
    if job["role"] == "mcp" and job["path"] == "/health/ready":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    def request(role):
        try:
            return exchange(ctx, (job["ip"], job["port"]), job["host"], role, job["path"])
        except (flow.Pending, flow.Blocked):
            raise
        except (ssl.SSLEOFError, ssl.SSLZeroReturnError):
            raise flow.failure(role, "CONNECT") from None
        except ssl.SSLError:
            raise flow.failure(role, "CONNECT" if role == "mcp" else "TLS") from None
        except (OSError, http.client.RemoteDisconnected):
            raise flow.failure(role, "CONNECT") from None
        except Exception:
            raise flow.failure(role, "HTTP") from None
    if job["role"] == "authorization" and request("anonymous") != job["receiver"]:
        raise flow.failure("m8", "PIN")
    if "cert" in job:
        with open(job["cert"], "rb") as cert:
            pinned = Path(f"/proc/self/fd/{cert.fileno()}")
            try:
                ctx.load_cert_chain(pinned, job["key"], password="")
            except ssl.SSLError:
                if job["role"] == "mcp":
                    raise flow.failure("mcp", "CONNECT") from None
                raise
            sent = fingerprint(pinned)
    observed = request(job["role"])
    if job["role"] == "authorization":
        if observed != job["receiver"]:
            raise flow.failure("m8", "PIN")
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


def probe(table, role, *, client=None):
    if role == "mcp" and client is None and "gatewayPort" in table["inventory"]["docker"][role]:
        # Both listeners must serve the same renewed leaf, each to its own client.
        state = probe(table, role, client="m8")
        if probe(table, role, client="gateway") != state:
            raise flow.failure(role, "LEAF")
        return state
    inv, rows = table["inventory"], table["rows"]
    client = client or rows[role]["verify"]
    peer = "m8" if role == "authorization" else role
    identity = role if role == "authorization" else client
    _, pid, _, binds = inspect(table, client)
    _, peer_pid, ip, _ = inspect(table, peer)
    service = inv["docker"][peer]
    if peer == "mcp" and client == "m8":
        with checking(peer, "READINESS"):
            module_ready(service, peer_pid)
    files = rows[identity]["files"]
    mount = inv["docker"][client]["mount"]
    if Path(files[0]["path"]).parent != Path(binds[mount]):
        raise flow.failure(client, "MOUNT")
    path = {"public": "/.well-known/oauth-protected-resource",
            "iam": "/realms/"+inv["realm"]+"/.well-known/openid-configuration",
            "gateway": "/", "m8": "/health/ready", "mcp": "/",
            "authorization": "/internal/analysis-batch/v1/revoke"}.get(role, "/actuator/health/readiness")
    job = dict(role=role, peer=peer, host=rows[peer]["names"][0], ip=ip, port=service["port"],
               uid=files[0]["uid"], caPins=inv.get("caPins", [inv["caSha256"]]), path=path)
    if peer == "mcp" and client == "gateway":
        job.update(port=service["gatewayPort"], path="/health/ready")
    # Pin the live mount before dropping privileges. No key bytes in argv, stdin or stdout.
    with checking(client, "NAMESPACE"), ExitStack() as stack:
        net = stack.enter_context(open(f"/proc/{pid}/ns/net", "rb"))
        root = Path(f"/proc/{pid}/root")
        directory = os.open(root/mount.lstrip("/"), os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with checking(client, "MOUNT"):
                require(os.path.samestat(os.fstat(directory), os.stat(binds[mount])))
            base = Path(f"/proc/self/fd/{directory}")
            trust = mount+"/ca.pem"
            if role not in ("postgres", "iam", "public"):
                job.update(cert=str(base/Path(files[0]["path"]).name), key=str(base/Path(files[1]["path"]).name))
            if role == "authorization":
                job["receiver"] = fingerprint(Path(rows[peer]["certificate"]))
            if role in ("postgres", "iam", "public") and client != "iam":
                trust = "/home/onboarding/.postgresql/root.crt" if role == "postgres" else "/trust/ca.pem"
                with checking(client, "MOUNT"):
                    require(binds[trust] == rows[role]["chain"])
            ca = stack.enter_context((root/trust.lstrip("/")).open("rb"))
            expected_ca = binds.get(trust, str(Path(binds[mount])/"ca.pem"))
            with checking(client, "MOUNT"):
                require(os.path.samestat(os.fstat(ca.fileno()), os.stat(expected_ca)))
            job["ca"] = ca.fileno()
            result = subprocess.run(["/usr/bin/nsenter", "--net=/proc/self/fd/"+str(net.fileno()),
                                     sys.executable, "-I", "-B", __file__, "connect"],
                                    input=json.dumps(job).encode(), pass_fds=(directory, net.fileno(), ca.fileno()),
                                    timeout=12, capture_output=True)
            data = result.stdout.decode("ascii").strip()
            if result.returncode:
                if data in flow.TRANSIENT | flow.PERMANENT:
                    source = client if data in ("CLIENT", "CA", "PERMISSION") else peer
                    raise flow.failure(source, data)
                raise flow.failure(client, "NAMESPACE")
            require(re.fullmatch("[a-f0-9]{64}", data))
            return data
        finally:
            os.close(directory)


def ready(table, role, seconds=100):
    with checking(role, "CERTIFICATE"):
        expected = fingerprint(Path(table["rows"][role]["certificate"]))
    deadline = time.monotonic() + seconds
    while True:
        try:
            with checking(role, "CLIENT"):
                if probe(table, role) == expected:
                    return expected
                raise flow.failure(role, "LEAF")
        except flow.Pending as error:
            if error.args[1] not in ("LEAF", "CONNECT", "READINESS", "TIMEOUT"):
                raise
            if role == "m8" and not clock.kernel().ready:
                raise flow.failure(role, "CLOCK") from None
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def apisix_document(path, role):
    """The route bundle can exceed the 1 MiB expiry record limit."""
    import yaml
    with checking(role, "APISIX"):
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and path.resolve() == path)
        # Same bound as gateway_bundle.LIMIT for unpacked resources.
        limit = 32 << 20
        if info.st_size > limit:
            raise flow.failure(role, "APISIX_SIZE")
        with path.open("rb") as stream:
            require(os.path.samestat(info, os.fstat(stream.fileno())))
            raw = stream.read(limit+1)
        require(len(raw) == info.st_size)
        loader = vars(yaml).get("CSafeLoader")
        doc = yaml.load(raw, Loader=loader) if loader else yaml.safe_load(raw)
        listener, = doc["ssls"]
        require(listener["id"] == role)
        return raw, doc, listener


def update_apisix(row, role):
    if os.name != "posix":
        return _update_apisix(row, role)
    import fcntl
    directory = os.open(Path(row["files"][0]["path"]).parent, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        _update_apisix(row, role)
    finally:
        os.close(directory)


def _update_apisix(row, role):
    import yaml
    leaf, key = (Path(f["path"]) for f in row["files"])
    path = leaf.parent/"apisix.yaml"
    previous, doc, listener = apisix_document(path, role)
    with checking(role, "SNI"):
        require(listener["snis"] == row["names"])
    if role == "gateway":
        listener["client"]["ca"] = (leaf.parent/"ca.pem").read_text("ascii")
    listener.update(cert=leaf.read_text("ascii"), key=key.read_text("ascii"))
    raw = (yaml.safe_dump(doc)+"#END\n").encode()
    if previous != raw:
        atomic(path, raw, row["files"][0]["uid"])


def publish_listener(table):
    """Keep the live private listener in etcd in sync with the managed pair."""
    import yaml
    inv = table["inventory"]
    row = table["rows"]["gateway"]
    folder = Path(row["certificate"]).parent
    deployment = yaml.safe_load(read(folder/"config.yaml"))["deployment"]
    if deployment["role"] != "traditional":
        return
    listener = apisix_document(folder/"apisix.yaml", "gateway")[2]
    require(listener["snis"] == row["names"])
    cid = inspect(table, "gateway")[0]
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
    from tools.platform_restart import identity
    # manager.cycle runs these workers under maintenance_lock. Do not reacquire it.
    module, = (role for role, row in inv["docker"].items() if row == app)
    with checking(module, "RECEIPT"):
        fmt = ('[{{json (index .Config.Labels "ouf.install.plan")}},'
               '{{json (index .Config.Labels "ouf.release.plan")}},{{json .Image}}]')
        try:
            label, release, image = json.loads(docker(inv, "inspect", "-f", fmt, cid))
            state = identity.EXECUTOR/"state"
            policy = identity.read(identity.EXECUTOR/"profile.json")
            profile = policy["modules"][module]
            require(profile["module"] == module and profile["container"] == app["name"]
                    and profile["journal"] == app["journal"] and profile["dockerSocket"] == inv["socket"]
                    and profile["ci"]["imageId"] == app["imageId"] and "install" in profile)
            plan, tip, _, _ = identity.installed_version(
                state, profile, dict(Id=cid, Image=image), lambda _: release, {}, generation=True)
            require(label == tip["planSha256"] and plan["ci"]["imageId"] == app["imageId"])
            return image
        except (identity.OpenTransaction, OSError):
            raise flow.failure(module, "BUSY") from None


def restart_module(inv, app, cid):
    from tools.module_release import supervised_gate
    from tools.platform_restart import docker as restart

    def observe():
        raw = docker(inv, "inspect", "-f", restart.GATE_INSPECT, cid)
        found, name, status, since, pid, image, entry, cmd = json.loads(raw)
        require(found == cid and name == "/"+app["name"] and image == expected_image
                and status == "running" and pid > 1 and since)
        if "journal" not in app and entry + cmd == app["command"]:
            return (since, pid), "direct"  # Semantic on the first lab boot.
        require(entry == supervised_gate.ENTRY and cmd == app["command"])
        return (since, pid), restart.pid1_state(pid, dict(entrypoint=entry, command=cmd))

    expected_image = installed(inv, app, cid) if "journal" in app else app["imageId"]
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
        with checking(service, "GATE"):
            state = supervised_gate.pid1_state(task, gate)
            if state in ("armed", "arming"):
                raise ack.Reload("GATE")
            if state == "restarting":
                raise flow.failure(service, "STARTING")
            if state != "application":
                require("journal" not in app and (task/"cmdline").read_bytes() ==
                        supervised_gate.command_line(app["command"]))
    mount = app["mount"]
    folder = Path(binds[mount])
    files = []
    if not trust_only or service == "postgres":
        for entry in rows[role]["files"]:
            path = Path(entry["path"])
            with checking(service, "MOUNT"):
                require(path.parent == folder)
            files.append((path, mount+"/"+path.name))
    if service != "postgres":
        root = Path(inv["root"])
        ca = folder/"ca.pem"
        with checking(service, "CA"):
            require(hashlib.sha256(read(ca)).hexdigest() == inv["caSha256"])
        files.append((ca, mount+"/ca.pem"))
        if service in ("gateway", "public"):
            # APISIX copies both files at boot. Its inbound trust is embedded
            # in the listener, separate from the outbound CA file.
            for name in ("config.yaml", "apisix.yaml"):
                files.append((folder/name, mount+"/"+name))
            _, _, listener = apisix_document(folder/"apisix.yaml", service)
            with checking(service, "SNI"):
                require(listener["snis"] == rows[service]["names"])
            if service == "gateway":
                with checking(service, "CLIENT_CA"):
                    require(listener["client"]["ca"].encode("ascii") == read(ca))
        if service == "public" and "/upstream" in binds:
            for entry in rows["gateway"]["files"]:
                path = Path(entry["path"])
                files.append((path, "/upstream/"+path.name))
        reader = service.endswith("-acquisition-reader")
        if service == "mcp" or reader or "command" in app:
            with checking(service, "CA"):
                require(hashlib.sha256(read(root/"ca.pem")).hexdigest() == inv["caSha256"])
        if service == "mcp":
            files.append((root/"ca.pem", "/trust/ca.pem"))
        elif service == "control" or reader:
            files.append((root/"truststore", "/trust/cacerts"))
            if reader:
                files.append((root/"ca.pem", "/home/ouf/.postgresql/root.crt"))
        elif "command" in app:
            home = "onboarding" if service == "onboarding" else "ouf"
            files.append((root/"ca.pem", "/home/"+home+"/.postgresql/root.crt"))
            if service in inv["stores"]:
                store = Path(inv["stores"][service])
                files.append((store, "/storage/"+store.name))
            else:
                files.append((root/"truststore", "/trust/cacerts"))
    with checking(service, "EPOCH"):
        raw = docker(inv, "inspect", "-f", ack.FRAME, cid)
        if json.loads(raw)[2] != pid:
            raise flow.failure(service, "CHANGED")
        return ack.epoch(raw, cid, files, postmaster=service == "postgres")


def restart_and_wait(table, role, trust_only):
    service = flow.service(role)
    with checking(service, "RESTART"):
        restart_service(table, service)
    deadline = time.monotonic()+100
    while True:
        try:
            with checking(service, "EPOCH"):
                sample(table, role, trust_only=trust_only)
            app = table["inventory"]["docker"].get(service, {})
            if "readiness" in app:
                pid = inspect(table, service)[1]
                with checking(service, "READINESS"):
                    module_ready(app, pid)
            return
        except ack.Reload as error:
            # USR1 can still be in flight. A stale inode after a full
            # restart, on the other hand, cannot be repaired by polling.
            if error.args != ("GATE",) or time.monotonic() >= deadline:
                raise flow.failure(service, "RELOAD") from None
        except flow.Pending:
            if time.monotonic() >= deadline:
                raise
        time.sleep(0.25)


def loaded(table, role, *, trust_only=False):
    with checking(role, "EPOCH"):
        ack.confirm(role, lambda:sample(table, role, trust_only=trust_only), lambda:None,
                    lambda:restart_and_wait(table, role, trust_only))


def peers(table, role):
    names = [role, table["rows"][role]["verify"]]
    if role == "authorization":
        names.append("m8")
    if role == "mcp" and "gatewayPort" in table.get("inventory", {}).get("docker", {}).get(role, {}):
        names.append("gateway")
    if role == "postgres" and table.get("inventory", {}).get("iamPostgres"):
        names.append("iam")
    return list(dict.fromkeys(names))


def prepare_clients(table, role):
    # reload runs in a separate unit, before the challenge. Its first
    # handshake needs the same live client mounts as the final quorum.
    for name in peers(table, role)[1:]:
        try:
            with checking(name, "EPOCH"):
                sample(table, name)
        except ack.Reload:
            restart_and_wait(table, name, False)


def reload_service(table, role):
    inv = table["inventory"]
    service = "onboarding" if role == "authorization" else role
    if role == "postgres":
        prepare_clients(table, role)
        cid = inspect(table, role)[0]
        docker(inv, "kill", "--signal=HUP", cid)
        try:
            ready(table, role, 10)
        except (TimeoutError, flow.Pending) as error:
            if isinstance(error, flow.Pending) and error.args[1] != "LEAF":
                raise
            inspect(table, table["rows"][role]["verify"])
            restart_service(table, role)
            ready(table, role)
        return
    if role in ("gateway", "public"):
        update_apisix(table["rows"][role], role)
    if role == "gateway":
        publish_listener(table)
    loaded(table, role)
    prepare_clients(table, role)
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
    participants = peers(table, role)
    restarted = set()

    def observe(name):
        # The probe uses both the client's identity and its trust.
        with checking(name, "EPOCH"):
            try:
                return sample(table, name)
            except ack.Reload:
                raise ack.Reload(name) from None

    def verify():
        inv = table["inventory"]
        for service in dict.fromkeys(map(flow.service, participants)):
            if service == "control" or service.endswith("-acquisition-reader") or service != "mcp" and "command" in inv["docker"].get(service, {}):
                with checking(service, "JAVA_TRUST"):
                    check_java_trust(inv, service)
        if ready(table, role, 60) != actual:
            raise flow.failure(role, "LEAF")
        # A fresh PostgreSQL handshake from the IAM namespace uses the CA
        # directory mounted for PgJDBC, even when its pool has old sessions.
        if role == "postgres" and inv.get("iamPostgres"):
            with checking("iam", "CLIENT"):
                if probe(table, role, client="iam") != actual:
                    raise flow.failure(role, "LEAF")

    while True:
        try:
            ack.quorum({name: lambda name=name: observe(name) for name in participants}, verify)
            return
        except ack.Reload as error:
            name, = error.args
            service = flow.service(name)
            if service in restarted:
                raise flow.failure(service, "RELOAD") from None
            restarted.add(service)
            restart_and_wait(table, name, False)
            # Discard both sweeps and the handshake, even on a late reload.
        except flow.Pending:
            raise
        except ack.MissingAck as error:
            name = error.args[0] if error.args else role
            raise flow.failure(name, "CHANGED") from None


@contextmanager
def worker(state, role, code):
    try:
        with checking(role, code):
            yield
    except (flow.Pending, flow.Blocked) as error:
        flow.report(role, error)
        save(state/"errors/worker.failure", dict(service=error.args[0], check=error.args[1], status=error.status))
        raise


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
            task = json.loads(read(state/"trust.job"))
            with worker(state, task["role"], "TRUST"):
                deploy(table, state, log["items"]["ca"], task)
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
        try:
            with checking(role, "CERTIFICATE"):
                leaf = Path(row["certificate"])
                actual = validate(row, leaf)
            with checking(role, "CA"):
                require(hashlib.sha256(read(Path(row["chain"]))).hexdigest() == inv["caSha256"])
            with checking(role, "QUORUM"):
                verify_live(table, role, actual)
        except (flow.Pending, flow.Blocked) as error:
            flow.report(role, error)
            save(result, dict(challenge=challenge, status=error.status,
                              service=error.args[0], check=error.args[1]))
            return
        save(result, dict(role=role, client=row["verify"], challenge=challenge,
                          leafSha256=actual, ok=True))
    else:
        require(op == "reload")
        with worker(state, role, "RELOAD"):
            reload_service(table, role)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["connect"]:
            try:
                with checking("client", "CLIENT"):
                    print(connect(json.load(sys.stdin)))
            except (flow.Pending, flow.Blocked) as error:
                print(error.args[1])
                sys.exit(75 if isinstance(error, flow.Pending) else 2)
        else:
            main(*sys.argv[1:])
    except Exception as error:
        # Where it stopped, never a value: paths, names and replies stay out of the journal.
        where = error.__traceback__
        while where.tb_next and where.tb_next.tb_frame.f_code.co_filename == __file__:
            where = where.tb_next
        print("Posizione runtime.py", where.tb_lineno, type(error).__name__, file=sys.stderr)
        sys.exit(75)
