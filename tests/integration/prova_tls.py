#!/usr/bin/env python3
"""Disposable Linux VM only. Root, systemd, local Docker labelled ouf.rehearsal=tls968.
Preload APISIX (as in prova_generale) and python:3.12-slim. No registry access.
Reserves /opt/ouf-a2 for the stand-in's installation archive until cleanup.
"""
import argparse
from contextlib import ExitStack
import json
import os
import re
from pathlib import Path
import shutil
import sys
import tempfile
import time
import traceback

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from tools.cert_autorenew import adapters, authority, common, identity, manager, runtime, table
from tools.module_release import history, install_operation, protections, public_output, supervised_gate
from tools.module_release.contract import digest
from tools.module_release.docker import Docker
from tools.platform_restart import identity as restart_identity
from tools.site_profile import access, d213, foundation, minima, renew
from tools.site_profile.foundation import APISIX_START, apisix_mounts


# Only the two endpoints are stand-ins. They load their key and CA once.
SERVER = """
import http.server, os, signal, ssl, sys, threading
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/check" and self.server is not main:
            self.send_error(404)
            return
        if self.server is main:
            names = self.connection.getpeercert()["subjectAltName"]
            if ("DNS", os.environ["MCP_SERVER_CLIENT_NAME"]) not in names:
                self.send_error(403)
                return
        self.send_response(204)
        self.end_headers()
    def log_message(self, *args):
        pass
role, port = sys.argv[1:3]
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.verify_mode = ssl.CERT_REQUIRED
tls.load_verify_locations('/config/ca.pem')
tls.load_cert_chain('/config/'+role+'.pem', '/config/'+role+'.key')
server = http.server.HTTPServer(('', int(port)), Handler)
server.socket = tls.wrap_socket(server.socket, server_side=True)
main = None
if role == 'mcp':
    gateway = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    gateway.minimum_version = ssl.TLSVersion.TLSv1_3
    gateway.verify_mode = ssl.CERT_REQUIRED
    gateway.load_verify_locations(os.environ["MCP_SERVER_CA_FILE"])
    gateway.load_cert_chain(os.environ["MCP_SERVER_CERT_FILE"], os.environ["MCP_SERVER_KEY_FILE"])
    main = http.server.HTTPServer(('', int(sys.argv[3])), Handler)
    main.socket = gateway.wrap_socket(main.socket, server_side=True)
    threading.Thread(target=main.serve_forever, daemon=True).start()
    health = http.server.HTTPServer(('127.0.0.1', int(sys.argv[4])), Handler)
    threading.Thread(target=health.serve_forever, daemon=True).start()
server.serve_forever()
"""
ROLES = ("gateway", "mcp", "m8")
UID = dict(gateway=636, mcp=10005, m8=11234)
PORT = dict(gateway=8443, mcp=8444, m8=9443)
SOCKET = "/var/run/docker.sock"


def check(ok, code):
    if not ok:
        raise ValueError(code)


def docker(*args):
    return runtime.docker(dict(socket=SOCKET), *args).decode().strip()


def inventory(base, code, gen, network, image):
    ca = str(base/"ca.pem")
    rows = dict(ca=table.row("ca", "authority", "ca", "issue.py", "lab", [],
                             [table.target(ca, 0, "0444")], "trust", "all", usage=["ca"],
                             days=365, advance=120, overlapDays=91))
    services = {}
    site = dict(root=str(base), access=dict(control={}, codeRoot=str(code), privateHost="private."+gen+".test",
                exchangeHost="exchange."+gen+".test", m8Host="batch."+gen+".test"),
                attempts=10, modules=dict(mcp=dict(container=gen+"-mcp", port=8080)))
    for role, client in zip(ROLES, ("mcp", "m8", "mcp")):
        folder = base/role
        files = [table.target(str(folder/(role+ext)), UID[role]) for ext in (".pem", ".key")]
        uri = "spiffe://"+gen+"/ouf/"+role
        rows[role] = table.row(role, "internal", "ca", "issue.py", "lab", renew.names(site, role),
                               files, "ouf-tls@"+role+".service", client, usage=["server", "client"],
                               certificate=files[0]["path"], chain=ca, sha256=identity.pin(uri), uri=uri)
        services[role] = dict(name=gen+"-"+role, port=PORT[role], mount="/lab" if role == "gateway" else "/config")
    module = site["modules"]["mcp"]
    ready = d213.module_readiness(site, "mcp")
    services["mcp"].update(command=command("mcp")+[str(module["port"]), str(ready["port"])],
                           imageId=image, journal=str(base/"journal"), gatewayPort=module["port"],
                           readiness=ready, env=access.mcp_server(site))
    inv = dict(root=str(base), storageRoot=str(base/"unused"), generation=gen, realm="lab",
               stores={}, docker=services, network=gen, networkId=network, socket=SOCKET,
               caSha256=authority.digest(Path(ca).read_bytes()))
    table.write_units(base, site, inv, rows)
    return dict(inventory=inv, rows=rows)


def command(role):
    return ["python3.12", "-B", "-c", SERVER, role, str(PORT[role])]


def install(base, cleanup):
    # Use the generated systemd sandboxes, including the unprivileged issuer.
    units = ["ouf-certificati@.service", "ouf-prova-tls@.service", "ouf-tls@.service",
             "ouf-autorita.service", "ouf-fiducia.service"]
    installed = adapters.run("systemctl", "list-unit-files", "--no-legend").decode()
    check(not any(line.startswith("ouf-") for line in installed.splitlines()), "UNIT_EXISTS")
    paths = [Path("/run/systemd/system")/name for name in units]
    lib = Path("/usr/libexec/ouf")
    lib.mkdir(mode=0o755, exist_ok=True)
    check(lib.resolve() == lib and not lib.stat().st_uid and not lib.stat().st_mode & 0o022, "PROBE_DIR")
    paths.extend(lib/("prova-tls-"+r) for r in ("mcp", "m8"))
    cleanup.callback(adapters.run, "systemctl", "daemon-reload")
    for path in paths:
        with path.open("xb") as target:
            cleanup.callback(path.unlink)
            target.write((base/path.name).read_bytes())
            os.fchmod(target.fileno(), 0o700 if path.parent == lib else 0o644)
    adapters.run("systemctl", "daemon-reload")


def gateway(folder, row, mcp):
    import yaml
    upstream = dict(type="roundrobin", nodes=[dict(host=mcp["name"], port=mcp["gatewayPort"], weight=1)])
    access.module_upstream(upstream)
    routes = [dict(id="check", uri="/check", methods=["GET"], upstream=upstream, plugins={"request-id": {}})]
    site = dict(domain=row["names"][1], gatewayPort=443, modules={},
                access=dict(privateHost=row["names"][0], privatePort=PORT["gateway"], control={}))
    config, listener = foundation.apisix(site, "gateway", folder, row["names"], routes, [])
    adapters.atomic(folder/"config.yaml", yaml.safe_dump(config).encode(), 636)
    adapters.atomic(folder/"apisix.yaml", yaml.safe_dump(dict(routes=routes, ssls=[listener])).encode(), 636)
    runtime.update_apisix(row, "gateway")
    # Same protected sources as the first installation.
    for name in ("config.yaml", "apisix.yaml"):
        (folder/name).chmod(0o440)


def module_request(inv, stamp):
    # Keep Entrypoint and Cmd distinct, as checked by restart_module.
    # The CLI's --entrypoint accepts only the first word of the gate.
    app = inv["docker"]["mcp"]
    root = Path(inv["root"])
    mounts = [dict(Type="bind", Source=str(root/name), Target=dest, ReadOnly=True)
              for name, dest in (("mcp", app["mount"]), ("ca.pem", "/trust/ca.pem"))]
    return dict(Image=app["imageId"], User="10005:10005", Labels={install_operation.LABEL:stamp},
                Entrypoint=supervised_gate.ENTRY, Cmd=app["command"],
                Env=[k+"="+v for k, v in app["env"].items()],
                HostConfig=dict(NetworkMode=inv["network"], Mounts=mounts, ReadonlyRootfs=True,
                                **protections.host("mcp", minima.LIMITS["mcp"][0] << 20)))


def reserve_executor(cleanup):
    root = restart_identity.EXECUTOR
    try:
        root.mkdir(mode=0o700)
    except FileExistsError:
        raise ValueError("A2_EXISTS") from None
    cleanup.callback(shutil.rmtree, root)


def plan_module(inv):
    """Single standalone apply, with the same empty label slot as ModuleInstall."""
    app = inv["docker"]["mcp"]
    root = restart_identity.EXECUTOR
    key = root/"fingerprint.key"
    adapters.atomic(key, os.urandom(32))
    request = module_request(inv, install_operation.EMPTY_LABEL)
    profile = dict(module="mcp", container=app["name"], journal=app["journal"], dockerSocket=inv["socket"],
                   ci=dict(imageId=app["imageId"]), install=dict(user=request["User"]), readiness=app["readiness"])
    adapters.save(root/"profile.json", dict(modules=dict(mcp=profile), fingerprintKeyFile=str(key)))
    with public_output.scope(profile, run="tls968/1", key_path=key):
        public_output.begin(profile, {}, request)
        plan = dict(module="mcp", operation=history.INSTALL, ci=profile["ci"], **public_output.run_fields(),
                    profileSha256=public_output.binding("profile", profile),
                    requestSha256=public_output.binding("install.request", request))
    stamp = digest(plan)
    request["Labels"][install_operation.LABEL] = stamp
    run = root/"state"/"1"
    run.parent.mkdir(mode=0o700)
    run.mkdir(mode=0o700)
    apply = dict(module="mcp", operation=history.INSTALL, run=run.name, phase="apply", digest=stamp)
    adapters.save(run/"plan", dict(status="PLANNED", plan=plan, planSha256=stamp))
    adapters.save(run/"approvals", ["apply"])
    adapters.save(run/"apply.review", dict(request=apply, review=digest(apply)))
    return request


def archive_module(cid, doc):
    """Publish the stand-in's READY installation once, after its loopback check."""
    root = restart_identity.EXECUTOR
    run = root/"state"/"1"
    policy = json.loads((root/"profile.json").read_bytes())
    profile = policy["modules"]["mcp"]
    plan = json.loads((run/"plan").read_bytes())["plan"]
    stamp = digest(plan)
    check(doc["Id"] == cid and doc["Image"] == plan["ci"]["imageId"]
          and doc["Config"]["Labels"][install_operation.LABEL] == stamp, "MODULE")
    with public_output.scope(profile, key_path=policy["fingerprintKeyFile"]):
        public_output.use_plan(plan)
        frame = install_operation.snapshot(doc)
    directory = Path(profile["journal"])/stamp
    directory.parent.mkdir(mode=0o700)
    directory.mkdir(mode=0o700)
    binding = dict(cid=cid, planSha256=stamp, frameSha256=frame)
    receipt = dict(binding, operation=history.INSTALL, status="READY", imageId=doc["Image"], readyHttp=204)
    adapters.save(directory/"plan.json", plan)
    adapters.save(directory/"created.json", dict(cid=cid))
    for name in ("generation.json", "signal.json"):
        adapters.save(directory/name, dict(cid=cid, generation=frame))
    adapters.save(directory/"receipt.json", receipt)
    adapters.save(run/"apply.result", receipt)
    # The Python stand-in has no maintenance worker. This witness belongs only to the fixture.
    adapters.save(run/"maintenance.proof", dict(binding, status="SUCCEEDED"))
    adapters.save(run.parent/"module-mcp.installed", dict(run=run.name, phase="apply", planSha256=stamp))


def launch(cleanup, data, role, image):
    inv = data["inventory"]
    app = inv["docker"][role]
    folder = Path(inv["root"])/role
    memory = minima.LIMITS[role][0] << 20
    args = [*protections.cli(role, memory), "--name", app["name"], "--network", inv["network"], "--mount",
            f"type=bind,src={folder},dst={app['mount']},readonly"]
    if role == "gateway":
        gateway(folder, data["rows"][role], inv["docker"]["mcp"])
        args += [*apisix_mounts(folder, image), "--group-add", "636", "--env", "APISIX_STAND_ALONE=true", "--entrypoint", "/bin/sh",
                 image, "-ec", APISIX_START]
    elif role == "m8":
        args += ["--user", f"{UID[role]}:{UID[role]}", "--read-only",
                 "--entrypoint", command(role)[0], image, *command(role)[1:]]
    if role == "mcp":
        engine = Docker(dict(dockerSocket=SOCKET))
        cid = engine.create(app["name"], plan_module(inv))
    else:
        cid = docker("create", "--pull=never", *args)
    cleanup.callback(docker, "rm", "-fv", cid)
    protections.inspect(docker, role, memory, cid)
    docker("start", cid)
    if role == "mcp":
        deadline = time.monotonic()+15
        gate = dict(entrypoint=supervised_gate.ENTRY, command=app["command"])
        found, pid, *_ = runtime.inspect(data, role)
        check(found == cid and docker("inspect", "-f", "{{.Image}}", cid) == image, "MODULE")
        while supervised_gate.pid1_state(Path("/proc")/str(pid), gate) != "armed":
            check(time.monotonic() < deadline, "GATE")
            time.sleep(.1)
        docker("kill", "--signal=USR1", cid)
        while True:
            try:
                runtime.module_ready(app, pid)
                break
            except ValueError:
                check(time.monotonic() < deadline, "READINESS")
                time.sleep(.2)
        archive_module(cid, engine.inspect(cid))
        runtime.installed(inv, app, cid)
    return cid


def drive(invoke, *args):
    """Only resume journalled work. Never issue another forced renewal."""
    deadline = time.monotonic()+60
    while True:
        items = invoke(*args)
        retries = [tx["retry"] for tx in items.values() if "retry" in tx]
        if not retries:
            return items
        delay = max(.25, min(retries)-time.time())
        check(delay <= 5 and time.monotonic()+delay < deadline, "RETRY_LIMIT")
        time.sleep(delay)
        args = ("controlla",)


def run(cleanup, apisix, python):
    check(os.geteuid() == 0 and Path("/run/systemd/system").is_dir(), "ROOT_SYSTEMD")
    check("ouf.rehearsal=tls968" in (json.loads(docker("info", "-f", "{{json .Labels}}")) or []), "ENGINE")
    images = [docker("image", "inspect", "-f", "{{.Id}}", ref) for ref in (apisix, python)]
    os.umask(0o077)
    reserve_executor(cleanup)
    base = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="tls968-", dir="/var/lib")))
    gen = base.name.replace("_", "0")
    state = base.parent/("ouf-"+gen+"-tls")
    private = Path("/etc/ouf")/gen
    private.parent.mkdir(exist_ok=True)
    check(private.parent.resolve() == private.parent and not private.parent.stat().st_uid
          and not private.parent.stat().st_mode & 0o022, "PRIVATE_ROOT")
    for path in (state, private):
        path.mkdir()
        cleanup.callback(shutil.rmtree, path)
    for role in ROLES:
        name = "ouf-certificati@"+role
        link, actual = base.parent/name, base.parent/"private"/name
        check(not os.path.lexists(link) and not os.path.lexists(actual), "ISSUER_EXISTS")
        cleanup.callback(clean_issuer, link, actual)
    code = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="tls968-", dir="/opt")))
    # Install only program files and schemas in the disposable issuer's search path.
    # Programs load their schemas on import, also from outside tools/.
    for area, pattern in (("tools", "*.py"), ("tools", "*.schema.json"),
                          ("config", "*.schema.json"), ("contracts", "*.schema.json")):
        for src in (REPO/area).rglob(pattern):
            if src.is_symlink() or "tests" in src.parts:
                continue
            dst = code/src.relative_to(REPO)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            dst.chmod(0o644)
    for path in [code, *code.rglob("*")]:
        if path.is_dir():
            path.chmod(0o755)
    network = docker("network", "create", "--internal", gen)
    cleanup.callback(docker, "network", "rm", network)
    from tools.cert_autorenew import issue
    issue.certs.create_authority(private, gen, 365)
    ca = (private/"ca.pem").read_bytes()
    adapters.atomic(base/"ca.pem", ca, mode=0o444)
    adapters.run("/usr/bin/keytool", "-importcert", "-noprompt", "-alias", "lab", "-file", base/"ca.pem",
                 "-storepass", "changeit", "-storetype", "PKCS12", "-keystore", base/"truststore")
    data = inventory(base, code, gen, network, images[1])
    install(base, cleanup)
    profile = base/"tls.json"
    pin = authority.digest(profile.read_bytes())

    def invoke(*args):
        # The expiry monitor also reports unrelated owners missing in this small lab.
        rc = manager.main([str(profile), pin, *args])
        check(rc in (0, 75), "MANAGER")
        return json.loads((state/"giornale.json").read_bytes())["items"]

    def cycle(*args):
        return drive(invoke, *args)

    for role in ROLES:
        folder = base/role
        folder.mkdir()
        os.chown(folder, 0, UID[role])
        folder.chmod(0o750)
        adapters.atomic(folder/"ca.pem", ca, gid=UID[role])
        items = cycle("rinnova", "--riga", role, "--iniziale")
        check(items[role]["phase"] == manager.LIVE, "PUBLISH")
    module = launch(cleanup, data, "mcp", images[1])
    before = docker("inspect", "-f", "{{.State.StartedAt}}", module)
    # Force an old single-file bind on the verifier, keeping the correct CA.
    adapters.atomic(base/"ca.pem", ca, mode=0o444)
    launch(cleanup, data, "m8", images[1])
    launch(cleanup, data, "gateway", images[0])

    def complete(items, role):
        tx = items[role]
        check(tx["phase"] == manager.DONE and tx["result"] == "RINNOVATO", "VERIFY_"+role)
        leaf = identity.fingerprint(Path(data["rows"][role]["certificate"]))
        check(leaf == tx["new"] == runtime.ready(data, role, 10), "DER_"+role)
        return leaf

    def through_gateway():
        from tools.collaudo.wire import Endpoint, Patience
        # The stand-in accepts /check only with TLS 1.3 and the Gateway SAN.
        target = Endpoint(runtime.inspect(data, "gateway")[2], PORT["gateway"],
                          data["rows"]["gateway"]["names"][0], base/"ca.pem",
                          (base/"mcp/mcp.pem", base/"mcp/mcp.key"))
        check(Patience(30)(target.call, "GET", "/check").status == 204, "GATEWAY_MCP_TLS")

    # Only gateway is allowed a turn here. MCP cannot fix itself later.
    complete(invoke("rinnova", "--riga", "gateway"), "gateway")
    check(before != docker("inspect", "-f", "{{.State.StartedAt}}", module), "NO_RESTART")
    items = cycle("controlla")
    first = {role:complete(items, role) for role in ROLES}
    through_gateway()
    print("TLS iniziali verificati", flush=True)
    for role in ROLES:
        check(complete(cycle("rinnova", "--riga", role), role) != first[role], "UNCHANGED")
    through_gateway()
    print("TLS rinnovi verificati", flush=True)
    tx = cycle("rinnova", "--riga", "ca")["ca"]
    check(tx["phase"] == authority.HOLD and tx["until"] > tx["latest"], "OVERLAP")
    # Advance only the overlap condition, never certificate validity or the host clock.
    common.overlap_time = lambda now: tx["until"]
    items = cycle("controlla")
    check(items["ca"]["phase"] == manager.DONE and items["ca"]["result"] == "RINNOVATO"
          and tx["old"] != tx["new"] == authority.digest((base/"ca.pem").read_bytes()), "RETIREMENT")
    data["inventory"]["caSha256"] = tx["new"]
    for role in ROLES:
        complete(items, role)
    through_gateway()
    print("TLS cambio autorità verificato")


def clean_issuer(link, actual):
    if link.is_symlink() and link.resolve() == actual:
        link.unlink()
    if actual.is_dir() and not actual.is_symlink():
        shutil.rmtree(actual)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apisix", required=True, help="Local APISIX image reference")
    parser.add_argument("--python", default="python:3.12-slim")
    options = parser.parse_args()
    start = time.monotonic()
    try:
        with ExitStack() as cleanup:
            run(cleanup, options.apisix, options.python)
    except Exception as error:
        code = str(error) if type(error) is ValueError and str(error).isidentifier() and str(error).isupper() else type(error).__name__
        print("TLS STOP", code, file=sys.stderr)
        # Codes and positions only: the values may name private paths.
        while error:
            frames = [f for f, _ in traceback.walk_tb(error.__traceback__)
                      if Path(f.f_code.co_filename).is_relative_to(REPO)]
            spots = [f"{Path(f.f_code.co_filename).name}:{line}" for f, line in traceback.walk_tb(error.__traceback__)
                     if f in frames][-5:]
            codes = [a for a in error.args if isinstance(a, str) and re.fullmatch("[A-Za-z0-9_.-]{1,48}", a)]
            print(" ", type(error).__name__, *codes, *spots, file=sys.stderr)
            error = error.__cause__ or error.__context__
        sys.exit(2)
    print("TLS durata", round(time.monotonic()-start, 2), "s")
