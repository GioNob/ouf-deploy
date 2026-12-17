"""Opt-in proof of the recovery timer on a real systemd and Docker Engine.

It restarts the Engine of the machine where it runs: use a disposable machine only, such as
the CI runner or a privileged container with its own Engine. An Engine that has any container
at the beginning is refused. Every object created here carries one exclusive label.
"""
import contextlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tools")]

from tools.module_release.frame import ENTRY
from tools.platform_restart.profile import canonical, sha

SERVER = r'''
import http.server, os, pathlib, socket, sys, threading, time
name = os.environ["NAME"]
dependency = os.environ.get("DEPENDENCY")
if pathlib.Path("/shared/broken-" + name).exists():
    sys.exit(9)
if dependency:
    with socket.create_connection((dependency, 8080), timeout=2):
        pass
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/memory":
            hold = []
            while True:
                hold.append(bytearray(os.urandom(1 << 20)))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"status":"UP"}')
    def log_message(self, *args):
        pass
with open("/shared/starts", "a") as log:
    print(time.time(), name, file=log, flush=True)
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
'''
PYTHON = "/usr/local/bin/python3.13"
COMMAND = [PYTHON, "-B", "/server.py"]


@unittest.skipUnless(os.environ.get("OUF_PLATFORM_WATCH_NATIVE") == "disposable-host", "opt-in disposable Linux host")
class NativeWatch(unittest.TestCase):
    def test_recovery_on_a_real_host(self):
        if os.geteuid() != 0:
            subprocess.run(["sudo", "-n", "env", "OUF_PLATFORM_WATCH_NATIVE=disposable-host",
                            sys.executable, "-B", __file__], check=True, timeout=1500)
            return
        self.assertEqual(self.docker("ps", "--all", "--quiet"), "", "the Engine is not empty: not a disposable host")
        self.prepare()
        for scenario in (self.disabled, self.crash, self.memory, self.engine_restart, self.release_waiting,
                         self.release_running, self.maintenance, self.governed_stop, self.dependency, self.crash_loop,
                         self.killed, self.two_watchers, self.back):
            print(scenario.__name__, flush=True)
            started = time.monotonic()
            self.settle()
            scenario()
            print(f"{scenario.__name__}: passed in {time.monotonic() - started:.0f} s", flush=True)

    def docker(self, *args, check=True):
        return subprocess.run(["docker", *args], check=check, stdout=subprocess.PIPE, text=True, timeout=180).stdout.strip()

    def create(self, name, entrypoint=(), environment=()):
        """Through the API, as the release does: the command line cannot set a list as entrypoint."""
        body = dict(Image=self.label.lower(), Entrypoint=list(entrypoint), Cmd=COMMAND, Labels={self.label: ""},
                    Env=["NAME=" + name, *environment],
                    HostConfig=dict(NetworkMode=self.label, Memory=96 << 20, MemorySwap=96 << 20,
                                    Binds=[f"{self.shared}:/shared"]))
        channel = http.client.HTTPConnection("localhost")
        channel.sock = socket.socket(socket.AF_UNIX)
        with contextlib.closing(channel):
            channel.sock.connect("/run/docker.sock")
            channel.request("POST", "/v1.44/containers/create?name=" + name, json.dumps(body),
                            {"Content-Type": "application/json"})
            answer = json.loads(channel.getresponse().read())
        self.assertIn("Id", answer, answer)
        return answer["Id"]

    def prepare(self):
        self.label = "ouf.watch-test-" + uuid.uuid4().hex[:12]
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/var/lib")))
        self.shared = self.base / "shared"
        self.shared.mkdir()
        build = self.base / "build"
        build.mkdir()
        (build / "server.py").write_text(SERVER)
        (build / "Dockerfile").write_text(f"FROM {os.environ.get('OUF_WATCH_IMAGE', 'python:3.13-slim')}\n"
                                          "COPY server.py /server.py\n")
        self.docker("build", "--network=none", "-q", "-t", self.label.lower(), str(build))
        self.addCleanup(self.docker, "image", "rm", self.label.lower(), check=False)
        self.docker("network", "create", "--internal", "--label", self.label, self.label)
        self.addCleanup(self.docker, "network", "rm", self.label, check=False)
        self.addCleanup(self.remove_containers)
        self.create("db")
        for name, dependency in (("app", "db"), ("api", "db")):
            self.create(name, ENTRY, ["DEPENDENCY=" + dependency])
        for peer in ("peer-a", "peer-b"):
            self.create(peer)
        self.docker("start", "db")
        for name in ("app", "api"):
            self.docker("start", name)
            time.sleep(1)
            self.docker("kill", "--signal=USR1", name)
            self.await_up(name, 15)
        self.journals = {name: self.journal(name) for name in ("app", "api")}
        self.install()

    def remove_containers(self):
        for cid in self.docker("ps", "--all", "--quiet", "--filter", "label=" + self.label).split():
            self.docker("rm", "--force", cid)

    def journal(self, name):
        """The producer-format release journal, for the container that is running now."""
        from test_platform_restart import ReleaseJournal
        from tools.module_release import frame, public_output
        new = json.loads(self.docker("inspect", name))[0]
        kept = json.loads(self.docker("inspect", self.create(name + "-retained", ENTRY)))[0]
        kept.update(Name="/" + name)
        # The base image declares a *_KEY variable: as for the real modules, the producer binds its
        # private inputs with a keyed digest that only the executor can compute.
        key = self.base / "fingerprint.key"
        if not key.exists():
            key.touch(mode=0o600)
            key.write_bytes(os.urandom(32))
        with public_output.scope(dict(module="example", journal=str(self.base)), key_path=key):
            return ReleaseJournal(self.base / ("executor-" + name), kept, new, "/run/docker.sock",
                                  frame.request(kept, new["Image"]))

    def install(self):
        binary = Path(shutil.which("docker")).resolve()
        for field in ("receipts", "incidents"):
            (self.base / field).mkdir(mode=0o700)
        def gated(name):
            return dict(containerName=name, gate=dict(entrypoint=ENTRY, identity=self.journals[name].binding),
                        readiness=dict(type="actuator", address="127.0.0.1", port=8080, path="/ready", acceptStatus=[200],
                                       jsonStatus="UP", timeoutSeconds=2, budgetSeconds=15))
        profile = dict(schema="ouf.platform-restart-profile.v1", governedElsewhere=["peer-a", "peer-b"],
                       docker=dict(path=str(binary), sha256=sha(binary.read_bytes())), dockerSocket="/run/docker.sock",
                       receipts=str(self.base / "receipts"), incidents=str(self.base / "incidents"),
                       inventoryTimeoutSeconds=30, stopTimeoutSeconds=2, bootRetryDelaysSeconds=[1],
                       levels=[dict(timeoutSeconds=20, containers=[dict(containerName="db", readiness=dict(
                                   type="tcp", network=self.label, port=8080, timeoutSeconds=1))]),
                               dict(timeoutSeconds=20, containers=[gated("app")]),
                               dict(timeoutSeconds=20, containers=[gated("api")])])
        self.profile = self.base / "profile-input.json"
        self.profile.write_bytes(canonical(profile))
        self.installer = ["--dest", str(self.base / "watch"), "--profile", str(self.profile),
                          "--profile-sha256", sha(canonical(profile)), "--unit-dir", "/etc/systemd/system",
                          "--checksum", shutil.which("sha256sum"), "--systemctl", str(Path(shutil.which("systemctl")).resolve())]
        self.addCleanup(self.admin, "remove", check=False)
        plan = self.admin("plan")
        self.assertEqual(self.admin("apply", "--plan-sha256", plan["planSha256"])["status"], "INSTALLED_DISABLED")

        # The governed restart shares receipts and lock. Here it uses the static gate of its own runbook.
        image = self.docker("inspect", "--format", "{{.Image}}", "app")
        for level in profile["levels"][1:]:
            level["containers"][0]["gate"] = dict(entrypoint=ENTRY, imageId=image, command=COMMAND)
        self.static = self.base / "profile-static.json"
        self.static.write_bytes(canonical(profile))

    def admin(self, mode, *extra, check=True):
        run = subprocess.run([sys.executable, "-B", str(ROOT / "tools/platform_restart/watch_install.py"), mode,
                              *self.installer, *extra], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        self.assertTrue(run.returncode == 0 or not check, run.stdout)
        return json.loads(run.stdout)

    def command(self, mode, *extra):
        return [sys.executable, "-I", "-B", str(self.base / "watch/watch.pyz"), mode, "--profile",
                str(self.base / "watch/profile.json"), "--profile-sha256", sha(self.profile.read_bytes()),
                "--receipts", str(self.base / "receipts"), *extra]

    def call(self, mode, *extra):
        run = subprocess.run(self.command(mode, *extra), capture_output=True, text=True, timeout=240)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return json.loads(run.stdout)

    def run_governed(self, operation, action, *extra):
        run = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/platform-restart.py"), operation, "--action", action,
                              "--profile", str(self.static), "--profile-sha256", sha(self.static.read_bytes()),
                              "--receipts", str(self.base / "receipts"), "--incidents", str(self.base / "incidents"), *extra],
                             capture_output=True, text=True, timeout=240)
        return json.loads(run.stdout)

    def governed(self, action):
        for _ in range(20):  # The timer may hold the shared lock for an instant.
            plan = self.run_governed("plan", action)
            if plan["status"] == "PLAN_READY":
                result = self.run_governed("apply", action, "--plan-sha256", plan["planSha256"])
                if result["status"] == "SUCCEEDED":
                    return
                plan = result
            time.sleep(1)
        self.fail(str(plan))

    def up(self, name):
        pid = self.docker("inspect", "--format", "{{.State.Pid}}", name, check=False) or "0"
        if pid == "0":
            return False
        return subprocess.run(["nsenter", "--target", pid, "--net", sys.executable, "-c",
                               "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/ready', timeout=2)"],
                              stderr=subprocess.DEVNULL).returncode == 0

    def await_up(self, name, seconds):
        deadline = time.monotonic() + seconds
        while not self.up(name):
            self.assertLess(time.monotonic(), deadline, name + " did not return\n" + self.journal_text())
            time.sleep(1)

    def journal_text(self):
        return subprocess.run(["journalctl", "-u", "ouf-platform-watch.service", "-n", "40", "--no-pager"],
                              capture_output=True, text=True).stdout

    def state(self, name):
        return self.docker("inspect", "--format", "{{.State.Status}} {{.State.StartedAt}}", name)

    def starts(self):
        return [line.split()[1] for line in (self.shared / "starts").read_text().splitlines()]

    def kill(self, name):
        with contextlib.suppress(ProcessLookupError):
            os.kill(int(self.docker("inspect", "--format", "{{.State.Pid}}", name)), 9)
        time.sleep(1)

    def settle(self):
        """Close the episodes, as fifteen minutes of regular service would do."""
        import fcntl
        directory = os.open(self.base / "receipts", os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            (self.base / "receipts/watch-state.json").unlink(missing_ok=True)
        finally:
            os.close(directory)

    # Scenarios, in order. The first one shows the condition that the timer has to solve.

    def disabled(self):
        self.kill("app")
        time.sleep(45)
        self.assertFalse(self.up("app"))
        check = {s["container"]: s for s in self.call("check")["services"]}
        self.assertEqual((check["app"]["condition"], check["app"]["recoverable"]), ("EXITED", True))
        self.admin("enable")
        self.await_up("app", 90)

    def crash(self):
        for name in ("db", "api"):
            self.kill(name)
        for name in ("db", "api"):
            self.await_up(name, 90)

    def memory(self):
        pid = self.docker("inspect", "--format", "{{.State.Pid}}", "app")
        subprocess.run(["nsenter", "--target", pid, "--net", sys.executable, "-c",
                        "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/memory', timeout=30)"],
                       stderr=subprocess.DEVNULL)
        self.assertEqual(self.docker("inspect", "--format", "{{.State.OOMKilled}}", "app"), "true")
        self.await_up("app", 90)

    def engine_restart(self):
        before = len(self.starts())
        subprocess.run(["systemctl", "restart", "docker.service"], check=True, timeout=120)
        self.assertFalse(self.up("db"))
        for name in ("db", "app", "api"):
            self.await_up(name, 120)
        self.assertEqual(self.starts()[before:], ["db", "app", "api"])
        for other in ("peer-a", "peer-b", "app-retained"):
            self.assertTrue(self.state(other).startswith("created"))

    def release_waiting(self):
        """A new container stays at the gate until its migration is approved."""
        receipt = self.journals["app"].tx / "receipt.json"
        parked = receipt.with_suffix(".parked")
        receipt.rename(parked)
        self.docker("restart", "--time", "1", "app")
        frozen = self.state("app")
        self.kill("api")
        self.await_up("api", 90)  # Another module does not wait for that approval.
        time.sleep(75)
        self.assertFalse(self.up("app"))
        self.assertEqual(self.state("app"), frozen)
        parked.rename(receipt)
        self.await_up("app", 60)

    def release_running(self):
        """The executor holds its lock while it stops and replaces a container."""
        holder = subprocess.Popen([sys.executable, "-c", "import fcntl,sys,time; f=open(sys.argv[1],'rb');"
                                   "fcntl.flock(f,fcntl.LOCK_EX); print('locked',flush=True); time.sleep(600)",
                                   str(self.journals["app"].root / "lock")], stdout=subprocess.PIPE, text=True)
        self.addCleanup(holder.kill)
        holder.stdout.readline()
        for name in ("db", "app"):
            self.kill(name)
        time.sleep(60)
        self.assertFalse(self.up("db") or self.up("app"))
        holder.kill()
        holder.wait()
        holder.stdout.close()
        for name in ("db", "app"):
            self.await_up(name, 90)

    def maintenance(self):
        self.assertEqual(self.call("maintenance-on", "--minutes", "2")["status"], "MAINTENANCE_ON")
        self.docker("stop", "--time", "1", "db")
        time.sleep(60)
        self.assertFalse(self.up("db"))
        self.await_up("db", 150)  # Nobody closed the maintenance: it expires.

    def governed_stop(self):
        self.governed("stop")
        time.sleep(60)
        self.assertFalse(any(self.up(name) for name in ("db", "app", "api")))
        self.governed("start")
        self.assertTrue(all(self.up(name) for name in ("db", "app", "api")))

    def dependency(self):
        """Without its dependency a service keeps being retried and returns with it."""
        (self.shared / "broken-db").touch()
        self.kill("db")
        self.kill("app")
        time.sleep(80)
        self.assertFalse(self.up("db") or self.up("app"))
        (self.shared / "broken-db").unlink()
        self.await_up("db", 300)
        self.await_up("app", 60)

    def crash_loop(self):
        before = int(self.attempts("api"))
        (self.shared / "broken-api").touch()
        self.kill("api")
        time.sleep(200)
        attempts = self.attempts("api") - before
        self.assertIn(attempts, (2, 3, 4), self.journal_text())  # Not the seven passes of that interval.
        (self.shared / "broken-api").unlink()
        self.await_up("api", 300)

    def attempts(self, name):
        return self.journal_text_all().count(f'"code":"SERVICE_STARTED","container":"{name}"')

    def journal_text_all(self):
        return subprocess.run(["journalctl", "-u", "ouf-platform-watch.service", "--no-pager", "-o", "cat"],
                              capture_output=True, text=True).stdout

    def killed(self):
        """Interrupted right after the start: the container is left at the gate."""
        self.admin("disable")
        self.settle()
        self.kill("app")
        time.sleep(11)
        before = self.state("app")
        watcher = subprocess.Popen(self.command("run"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while self.state("app") == before:
            time.sleep(0.01)
        watcher.kill()
        watcher.wait()
        self.assertFalse(self.up("app"))
        self.admin("enable")
        self.await_up("app", 150)

    def two_watchers(self):
        self.admin("disable")
        self.settle()
        self.kill("app")
        time.sleep(11)
        before = self.starts().count("app")
        twins = [subprocess.Popen(self.command("run"), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                 for _ in range(2)]
        results = [json.loads(p.communicate(timeout=120)[0]) for p in twins]
        self.assertEqual(sorted(bool(r.get("actions")) for r in results), [False, True], results)
        self.await_up("app", 20)
        self.assertEqual(self.starts().count("app"), before + 1)

    def back(self):
        self.assertEqual(self.admin("remove")["status"], "REMOVED")
        self.assertFalse((self.base / "watch").exists())
        self.assertTrue(all(self.up(name) for name in ("db", "app", "api")))


if __name__ == "__main__":
    unittest.main()
