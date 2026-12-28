#!/usr/bin/env bash
# Linux, root, local Python 3.13 image. No pull, no daemon-wide inventory.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec /usr/bin/python3.13 -I -B - "${1:-python:3.13-alpine}" <<'PY'
import http.client
import json
import os
import socket
import time
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path.cwd()))
from tools.platform_restart.power import Cycle, CONFIG, read, checked, DOCKER
from tools.platform_restart.power_engine import InventoryDocker
from tools.platform_restart.profile import GATE_LOOP, HEX, require

require(os.geteuid() == 0, "Eseguire da root per procfs e setns")
prefix = "test" + uuid.uuid4().hex[:16]
image = sys.argv[1]
require(not image.startswith("-"), "Immagine non valida")
owned = {}


class ScopedDocker(InventoryDocker):
    def command(self, *args, deadline=None):
        require(args[0] in ("inspect", "start", "stop", "kill") and args[-1] in owned,
                "ID fuori dalla prova")
        return super().command(*args, deadline=deadline)

    def inventory(self, targets):
        return [self.inspect(cid) for cid in owned]


class NoProvider:
    def closed(self, *, blocked):
        pass


def docker(*args):
    return subprocess.check_output([DOCKER, "--host", "unix:///run/docker.sock", *args],
                                   timeout=60, text=True, env={"PATH": os.defpath}).strip()


with tempfile.TemporaryDirectory() as work:
    directory = Path(work)
    cfg = read(CONFIG)
    cfg.update(stopSeconds=10, readySeconds=45, roles=[
        ["archive", "healthy", 8080], ["application", "mcp", 8080, "/ready"]])
    engine = ScopedDocker(dict(docker=dict(path=DOCKER, sha256=checked(DOCKER)), receipts=work,
                                dockerSocket="/run/docker.sock", inventoryTimeoutSeconds=30, stopTimeoutSeconds=10))
    def cycle(action, **kw):
        return Cycle(directory, cfg, engine, NoProvider(), "test", print).run(action, **kw)

    try:
        # Seed the photo with running applications. The second PID 1 uses the
        # exact gate, opened once for setup and once by the controller on restart.
        for role in ("archive", "application"):
            label = prefix + "-" + role
            args = ["create", "--pull=never", "--network=none", "--restart=no",
                    "--label", "test.ouf.owner="+prefix, "--name", label]
            if role == "archive":
                args += ["--health-cmd", "test -e /tmp/up", "--health-interval=1s", "--entrypoint",
                         "python3", image, "-c",
                         "import time,signal; signal.signal(15,lambda *_:exit()); open('/tmp/up','w').close(); time.sleep(600)"]
            else:
                code = """import signal,http.server
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204 if self.path == '/ready' else 404)
        self.end_headers()
signal.signal(15, lambda *_: exit())
http.server.HTTPServer(('127.0.0.1',8080),Handler).serve_forever()
"""
                # Preserve the entrypoint array without building or pulling images.
                entry = ["/bin/sh", "-c", GATE_LOOP, "ouf-gated-application"]
                body = dict(Image=image, Entrypoint=entry, Cmd=["/usr/local/bin/python3.13", "-c", code],
                            Labels={"test.ouf.owner":prefix},
                            HostConfig=dict(NetworkMode="none", RestartPolicy={"Name":"no"}))
                conn = http.client.HTTPConnection("localhost", timeout=30)
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(30)
                    sock.connect("/run/docker.sock")
                    conn.sock = sock
                    conn.request("POST", "/v1.44/containers/create?name="+label, json.dumps(body),
                                 {"Content-Type":"application/json"})
                    response = conn.getresponse()
                    require(response.status == 201, "Creazione fixture fallita")
                    cid = json.load(response)["Id"]
            if role == "archive":
                cid = docker(*args)
            require(HEX.fullmatch(cid), "ID non valido")
            owned[cid] = label
            docker("start", cid)
        step = dict(observation=dict(cid=cid), containerName=label)
        row = engine.inspect(cid)
        gate = dict(entrypoint=entry, command=row["cmd"], imageId=row["image"])
        deadline = time.monotonic()+15
        while engine.gate_state(step, gate, deadline)[1] != "armed":
            time.sleep(.1)
        engine.command("kill", "--signal=USR1", cid)
        while engine.gate_state(step, gate, deadline)[1] != "application":
            time.sleep(.1)
        cycle("stop", dry=True)
        cycle("stop")
        cycle("stop")
        cycle("start", dry=True)
        cycle("start")
        cycle("start")
        print("OK avvio, cancello e arresto isolati")
    finally:
        for cid in owned:
            docker("rm", "-f", cid)
PY
