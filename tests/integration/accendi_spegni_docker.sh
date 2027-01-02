#!/usr/bin/env bash
# Privileged Linux container, --pid=host, local engine socket. No pull.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec "${2:-/usr/bin/python3.13}" -I -B - "${1:-/usr/bin/docker}" "${3:-python:3.13-slim}" <<'PY'
from contextlib import ExitStack, nullcontext
from unittest.mock import patch
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, str(Path.cwd()))
from tools.platform_restart.power import Cycle, CONFIG, read, checked
from tools.platform_restart.power_engine import InventoryDocker
from tools.platform_restart.profile import GATE_LOOP, HEX, require

require(os.geteuid() == 0, "Eseguire da root per procfs e setns")
binary = str(Path(sys.argv[1]).resolve(strict=True))
image = sys.argv[2]
prefix = "test" + uuid.uuid4().hex[:16]
subnet = "198.18." + str(int(prefix[-2:], 16)) + "."
owned = {}
sock_path = "/run/docker.sock"
begin = time.monotonic()


class ScopedDocker(InventoryDocker):
    interrupt = False
    trigger_exit = False

    def command(self, *args, deadline=None):
        require(args[0] in ("inspect", "start", "stop", "kill") and args[-1] in owned,
                "ID fuori dalla prova")
        return super().command(*args, deadline=deadline)

    def inventory(self, targets):
        return [self.inspect(cid) for cid in owned]

    def change(self, action, cid, deadline):
        super().change(action, cid, deadline)
        if action == "stop" and self.interrupt:
            self.interrupt = False
            raise KeyboardInterrupt
        if action == "stop" and self.trigger_exit:
            # Drop the heartbeat after the plan. The first service exits on its
            # own while Docker is waiting for the stubborn service's SIGTERM.
            self.trigger_exit = False
            marker.unlink()


class NoHost:
    def snapshot(self):
        return {}

    def closed(self, *, blocked):
        pass


def docker(*args):
    return subprocess.check_output([binary, "--host", "unix://" + sock_path, *args],
                                   timeout=8, text=True, env={"PATH": os.defpath, "DOCKER_CONFIG": work,
                                                              "DOCKER_API_VERSION": "1.44"}).strip()


def create(role, index, entry, cmd):
    name = prefix + "-" + role
    endpoint = dict(IPAMConfig=dict(IPv4Address=subnet + str(index)), Aliases=[role + "-alias"])
    host = dict(NetworkMode=prefix, RestartPolicy=dict(Name="no"),
                Mounts=[dict(Type="bind", Source=str(source), Target="/heartbeat", ReadOnly=True)])
    body = dict(Image=image, Entrypoint=entry, Cmd=cmd, Labels={"test.ouf.owner":prefix},
                HostConfig=host, NetworkingConfig=dict(EndpointsConfig={prefix:endpoint}))
    conn = http.client.HTTPConnection("localhost", timeout=5)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(sock_path)
        conn.sock = sock
        conn.request("POST", "/v1.44/containers/create?name="+name, json.dumps(body),
                     {"Content-Type":"application/json"})
        response = conn.getresponse()
        require(response.status == 201, f"Creazione {name} fallita ({response.status}), verificare immagine locale")
        cid = json.load(response)["Id"]
    require(HEX.fullmatch(cid), "ID non valido")
    owned[cid] = name
    stack.callback(docker, "rm", "-f", cid)
    return cid


def timeout(*_):
    raise TimeoutError("Tempo della prova esaurito")


service = """import signal,http.server,os,sys
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204 if sys.argv[1] == 'application' else 200)
        self.end_headers()
role = sys.argv[1]
signal.signal(signal.SIGTERM, signal.SIG_IGN if role == 'stubborn' else lambda *_:sys.exit(0))
assert os.path.getsize('/heartbeat/token') > 0
server = http.server.HTTPServer(('127.0.0.1',8081 if role == 'application' else 8080), Handler)
server.timeout = 0.05
while role != 'fall' or os.path.exists('/heartbeat/token'):
    server.handle_request()
sys.exit(23)
"""

with ExitStack() as stack:
    # This isolated Engine fixture has neither an A2 installation nor a g2 supervisor.
    stack.enter_context(patch("tools.platform_restart.power.secure_next_boot", return_value=None))
    stack.enter_context(patch("tools.platform_restart.identity.idle_releases",
                              side_effect=lambda modules: nullcontext({name: {} for _, name, _ in modules})))
    work = stack.enter_context(tempfile.TemporaryDirectory())
    # Bind sources belong to the daemon host. Expose the very same subdirectory
    # to the controller in this mount namespace, without a shared /run mount.
    host_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/proc/1/root/run", prefix=prefix)))
    local = Path("/run") / host_dir.name
    if not local.exists():
        local.symlink_to(host_dir, target_is_directory=True)
        stack.callback(local.unlink)
    require(local.samefile(host_dir), "Cartella temporanea diversa sul nodo")
    source = local / "files"
    source.mkdir()
    marker = source / "token"
    marker.write_text("ok")
    cfg = read(CONFIG)
    cfg.update(stopSeconds=1, readySeconds=6, runSeconds=8, roles=[
        ["fall", "http", 8080, "/ready"], ["stubborn", "http", 8080, "/ready"],
        ["application", "mcp", 8081, "/ready"]])
    engine = ScopedDocker(dict(docker=dict(path=binary, sha256=checked(binary)), receipts=work,
                                dockerSocket=sock_path, inventoryTimeoutSeconds=8, stopTimeoutSeconds=1))
    boot = "first"
    def cycle(action, **kw):
        result = Cycle(Path(work), cfg, engine, NoHost(), boot, print, system=NoHost()).run(action, **kw)
        print(result)
        return result

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(50)
    network = docker("network", "create", "--internal", "--subnet", subnet+"0/28", prefix)
    require(HEX.fullmatch(network), "ID rete non valido")
    stack.callback(docker, "network", "rm", network)
    entry = ["/bin/sh", "-c", GATE_LOOP, "ouf-gated-application"]
    for index, role in enumerate(("fall", "stubborn", "application"), 2):
        cid = create(role, index, entry if role == "application" else [],
                     ["/usr/local/bin/python3.13", "-c", service, role])
        docker("start", cid)
        row = engine.inspect(cid)
        require(row["networks"][prefix]["static"] == subnet + str(index)
                and ["bind", str(source), "/heartbeat", False] in row["mounts"], "IP o bind errato")
        require(role+"-alias" in json.loads(docker("inspect", "-f",
                '{{json (index .NetworkSettings.Networks "' + prefix + '").Aliases}}', cid)), "Alias assente")

    def open_gate(cid, row):
        step = dict(observation=dict(cid=cid), containerName=owned[cid])
        gate = dict(entrypoint=entry, command=row["cmd"], imageId=row["image"])
        deadline = time.monotonic()+5
        for target in ("armed", "application"):
            while engine.gate_state(step, gate, deadline)[1] != target:
                time.sleep(.05)
            if target == "armed":
                engine.command("kill", "--signal=USR1", cid, deadline=deadline)

    open_gate(cid, row)
    cycle("stop", dry=True)
    engine.trigger_exit = True
    result = cycle("stop")
    forced = read(Path(work) / "stato.json")["forced"]
    require(forced[prefix+"-fall"]["exitCode"] == 23 and forced[prefix+"-stubborn"]["exitCode"] == 137
            and "chiuso di forza" in result, "Uscite forzate non registrate")
    cycle("start", dry=True)
    publish = threading.Timer(3, marker.write_text, args=("ok",))
    publish.start()
    stack.callback(publish.join)
    stack.callback(publish.cancel)
    cycle("start")
    require(marker.exists(), "Manca la pubblicazione tardiva")
    engine.interrupt = True
    try:
        cycle("stop")
    except KeyboardInterrupt:
        require(not engine.interrupt and sum(r["running"] for r in engine.inventory(set())) == 2,
                "Interruzione fuori sequenza")
    else:
        raise AssertionError("Manca l'interruzione")
    cycle("start")
    docker("kill", *owned)
    boot = "second"
    require("chiuso di forza" in cycle("start"), "Caduta non rilevata")
    require(all(r["running"] for r in engine.inventory(set())), "Ripartenza incompleta")

    # A module release replaces its container. The photo follows without stopping anyone.
    docker("stop", "-t", "1", cid)
    docker("rename", cid, owned[cid] + "-prima")
    released = create("application", 4, entry, ["/usr/local/bin/python3.13", "-c", service, "application"])
    owned.pop(cid)
    docker("start", released)
    open_gate(released, engine.inspect(released))
    before = {r["cid"]: r["startedAt"] for r in engine.inventory(set())}
    saved = (Path(work) / "stato.json").read_bytes()
    cycle("photo", dry=True)
    require((Path(work) / "stato.json").read_bytes() == saved, "La prova a vuoto ha scritto")
    cycle("photo")
    require(released in before and before == {r["cid"]: r["startedAt"] for r in engine.inventory(set())},
            "La fotografia ha toccato un servizio")
    docker("kill", *owned)
    boot = "third"
    cycle("start")
    require({r["cid"] for r in engine.inventory(set()) if r["running"]} == set(owned), "Fotografia nuova non usata")
    signal.alarm(0)
require(time.monotonic()-begin < 60, "Durata oltre un minuto")
print(f"OK prova isolata in {time.monotonic()-begin:.1f} s")
PY
