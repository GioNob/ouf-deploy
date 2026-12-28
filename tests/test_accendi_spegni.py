"""No daemon, sudo, host state or wall-clock sleeps."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from tools.platform_restart import power, power_engine, power_r3
from tools.platform_restart.profile import GATE_LOOP, Held, canonical, sha


class FakeDocker:
    def __init__(self):
        self.rows = {}
        self.events = []
        self.after = lambda event: None
        self.forced = self.stuck = None
        for i, label in enumerate(("demo-postgres", "demo-keycloak", "demo-apisix", "demo-udp",
                                   "demo-mcp", "demo-chatbot", "side-a", "side-b", "demo-prev"), 1):
            gate = i in (4, 5)
            self.rows[label] = dict(name=label, cid=f"{i:064x}", image="sha256:" + "f"*64,
                path="service", entry=["/bin/sh", "-c", GATE_LOOP, "ouf-gated-application"] if gate else [],
                cmd=["mcp" if i == 5 else "java", "ARGUMENT_PRIVATO"], status="running", running=True,
                restartPolicy={"name": "no"}, restarting=False, startedAt="old", pid=i+10, exitCode=0,
                oom=False, remove=False, aliases={"net": [label]}, mounts=[], opened=True, health=None,
                runtime="ouf-semantic-admitted-v2" if i in (7, 8) else "runc",
                networks={"net": dict(static=f"192.0.2.{i}", live=f"192.0.2.{i}")})
        self.rows["demo-udp"]["mounts"] = [["bind", "/run/example", "/auth", False]]
        self.rows["demo-prev"].update(running=False, status="exited", pid=0)

    def inventory(self, targets):
        return copy.deepcopy([v for k, v in self.rows.items() if v["running"] or k in targets])

    def find(self, cid):
        return next(v for v in self.rows.values() if v["cid"] == cid)

    def inspect(self, cid, deadline):
        return copy.deepcopy(self.find(cid))

    def event(self, *event):
        self.events.append(event)
        self.after(event)

    def change(self, action, cid, deadline):
        row = self.find(cid)
        assert row["runtime"] == "runc" and row["name"] != "demo-prev"
        if action == "stop" and row["name"] != self.stuck:
            row.update(running=False, status="exited", pid=0, exitCode=137 if row["name"] == self.forced else 0)
        elif action == "start":
            row.update(running=True, status="running", startedAt=str(len(self.events)), opened=False, pid=101)
        self.event(action, row["name"])

    def command(self, verb, signal, cid, deadline):
        row = self.find(cid)
        assert (verb, signal) == ("kill", "--signal=USR1") and row["running"] and not row["opened"]
        row["opened"] = True
        self.event("USR1", row["name"])

    def gate_state(self, step, gate, deadline):
        row = self.rows[step["containerName"]]
        return (row["startedAt"], row["pid"]), "application" if row["opened"] else "armed"

    def java_started(self, cid, since, deadline):
        return self.find(cid)["opened"]

    def postgres_ready(self, cid, port, deadline):
        return self.find(cid)["running"]


class FakeProvider(power_r3.Provider):
    def __init__(self, docker):
        self.cfg = dict(head=46)
        self.docker, self.refuse, self.authorized = docker, False, False
        self.mutate = lambda data: None
        self.say = lambda msg: None

    def closed(self, *, blocked=False):
        if self.authorized:
            raise Held("Lease autorizzato")

    def observation(self, running):
        candidates = {}
        for role, name in zip(("adapter", "southbound"), ("side-a", "side-b")):
            row = self.docker.rows[name]
            candidates[role] = dict(cid=row["cid"], docker=dict(RestartPolicy="no", Running=running,
                Status="running" if running else "exited", Pid=10 if running else 0),
                epoch=dict(state="STARTED" if running else "DELETED", live=running))
        return dict(candidates=candidates, authorization=dict(sequence=46, decision="OPERATE"),
                    supervisor=dict(state="ACTIVE" if running else "WAITING", authorizationSequence=46),
                    lease=dict(state="LEASE_READY" if running else "QUIESCED", leaseAuthorized=running),
                    tables={k: dict(inet=running, bridge=running) for k in candidates})

    def invoke(self, action, output, digest=None):
        if self.refuse:
            raise Held("R3 rifiuta")
        start = action == "start"
        claim = dict(schema="ouf.semantic-provider-r3-operate.v1", action=action, outputDirectory=str(output),
                     observation=self.observation(not start), **power_r3.COUNTERS)
        if start:
            claim["volatileRestore"] = dict(roles=dict(southbound=dict(removals=[])))
        claim["planSha256"] = sha(canonical(claim))
        if digest is None:
            data = dict(claim, status="PLAN_READY", lastObservation=claim["observation"], doNotRerunApply=False)
        else:
            assert digest == claim["planSha256"]
            output.mkdir()
            (output / "operate-claim.json").write_bytes(canonical(claim))
            for name in ("side-a", "side-b"):
                self.docker.rows[name].update(running=start, status="running" if start else "exited", pid=10 if start else 0)
            data = dict(claim, requestErrors=[], status="SEMANTIC_PROVIDER_R3_" + ("STARTED" if start else "STOPPED"),
                        lastObservation=self.observation(start))
            data["dockerStartRequests" if start else "dockerStopRequests"] = 2
        self.mutate(data)
        if digest:
            (output / "result.json").write_bytes(canonical(data))
            self.docker.event("R3", action)
        return data


class PowerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.cfg = power.read(power.CONFIG)
        self.now = 0
        self.logs = []
        self.docker = FakeDocker()
        self.provider = FakeProvider(self.docker)
        self.boot = "boot1"
        for target, result in ((power_r3, "custody"), (power_engine.controller, "tcp_ready"),
                               (power_engine.controller, "application_ready"), (power_engine, "run_ready")):
            mock = patch.object(target, result, return_value=True)
            setattr(self, result, mock.start())
            self.addCleanup(mock.stop)
        # Controller's default tcp callable was bound at import time.
        original = power_engine.PowerController.__init__
        def fake_tcp(ctl, cycle, rows):
            original(ctl, cycle, rows)
            ctl.tcp = self.tcp_ready
        tcp = patch.object(power_engine.PowerController, "__init__", fake_tcp)
        tcp.start()
        self.addCleanup(tcp.stop)

    def sleep(self, seconds):
        self.now += seconds

    def run_cycle(self, action, **args):
        return power.Cycle(self.directory, self.cfg, self.docker, self.provider, self.boot,
                           self.logs.append, clock=lambda: self.now, sleep=self.sleep).run(action, **args)

    def test_roundtrip_retries_and_no_secrets(self):
        with patch.object(power_r3, "command") as fake_sudo_systemctl, patch.object(power, "command") as host:
            host.return_value.returncode = 0
            self.run_cycle("stop", dry=True, machine=True)
            self.assertEqual(list(self.directory.iterdir()), [])
            self.assertFalse(self.docker.events)
            self.run_cycle("stop")
            self.run_cycle("stop", machine=True)
            self.assertEqual(host.call_args_list[-1].args[0], [power.SYSTEMCTL, "--no-ask-password", "poweroff"])
            fake_sudo_systemctl.assert_not_called()
        self.assertEqual(self.docker.events, [("R3", "stop")] + [("stop", "demo-"+name) for name in
                         ("chatbot", "mcp", "udp", "apisix", "keycloak", "postgres")])
        self.boot = "boot2"
        before = (self.directory / "stato.json").read_bytes()
        self.run_cycle("start", dry=True)
        self.assertEqual(before, (self.directory / "stato.json").read_bytes())
        self.run_ready.side_effect = lambda path: self.now >= 64
        self.application_ready.side_effect = lambda *_: self.application_ready.call_count > 1
        self.assertIn("R3 fermo", self.run_cycle("start"))
        events = self.docker.events.copy()
        self.run_cycle("start")
        self.assertEqual(self.docker.events, events)
        self.assertGreaterEqual(self.now, 64)
        self.assertEqual(events[7:], [("start", "demo-postgres"), ("start", "demo-keycloak"),
            ("start", "demo-apisix"), ("start", "demo-udp"), ("USR1", "demo-udp"),
            ("start", "demo-mcp"), ("USR1", "demo-mcp"), ("start", "demo-chatbot")])
        self.assertFalse(self.docker.rows["demo-prev"]["running"])
        for path in self.directory.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"ARGUMENT_PRIVATO", path.read_bytes())
        self.run_cycle("start", r3=True)
        self.run_cycle("start", r3=True)
        self.assertEqual(self.docker.events.count(("R3", "start")), 1)

    def test_refusal_and_counter_before_stop(self):
        self.provider.refuse = True
        with self.assertRaises(Held):
            self.run_cycle("stop")
        self.provider.refuse = False
        self.provider.mutate = lambda data: data.update(dockerStartRequests=1)
        with self.assertRaises(Held):
            self.run_cycle("stop")
        self.assertFalse(self.docker.events)

    def test_wrong_counter_after_claim_never_replay(self):
        self.provider.mutate = lambda data: data.update(dockerStopRequests=1) if data["status"] != "PLAN_READY" else None
        for _ in range(2):
            with self.assertRaises(Held):
                self.run_cycle("stop")
        self.assertEqual(self.docker.events, [("R3", "stop")])

    def test_missing_receipt_never_replay(self):
        invoke = self.provider.invoke
        def lost_reply(action, output, digest=None):
            if digest:
                raise KeyboardInterrupt
            return invoke(action, output)
        with patch.object(self.provider, "invoke", side_effect=lost_reply), self.assertRaises(KeyboardInterrupt):
            self.run_cycle("stop")
        with self.assertRaisesRegex(Held, "senza ricevuta"):
            self.run_cycle("stop")
        self.assertFalse(self.docker.events)

    def test_drift_before_claim_allows_new_plan(self):
        invoke = self.provider.invoke
        def changed(action, output, digest=None):
            if digest:
                self.provider.invoke = invoke
                raise power_r3.Unclaimed("Piano cambiato")
            return invoke(action, output)
        self.provider.invoke = changed
        with patch.object(power_r3.time, "sleep"):
            self.run_cycle("stop")
        self.assertEqual(self.docker.events.count(("R3", "stop")), 1)

    def test_still_authorized(self):
        self.provider.authorized = True
        with self.assertRaises(Held):
            self.run_cycle("stop")
        self.assertEqual(self.docker.events, [("R3", "stop")])

    def test_forced_even_after_interruption(self):
        self.docker.forced = "demo-keycloak"
        for _ in range(2):
            with self.assertRaises(Held):
                self.run_cycle("stop", machine=True)
        self.assertTrue(self.docker.rows["demo-postgres"]["running"])

    def test_external_gate_and_changed_generation(self):
        self.run_cycle("stop")
        row = self.docker.rows["demo-udp"]
        row.update(opened=False, status="running", running=True, pid=301, startedAt="alien")
        with self.assertRaisesRegex(Held, "avvio non provato"):
            self.run_cycle("start")
        self.assertNotIn(("USR1", "demo-udp"), self.docker.events)

    def test_transient_failed_start(self):
        self.run_cycle("stop")
        original = self.docker.change
        def fail_once(*args):
            self.docker.change = original
            raise Held("DOCKER_COMMAND_FAILED")
        self.docker.change = fail_once
        self.run_cycle("start")
        self.assertEqual(self.docker.events.count(("start", "demo-postgres")), 1)

    def test_signal_uncertain_is_not_replayed(self):
        self.run_cycle("stop")
        with patch.object(self.docker, "command", side_effect=Held("DOCKER_TIMEOUT")) as signal:
            for _ in range(2):
                with self.assertRaises(Held):
                    self.run_cycle("start")
            self.assertEqual(signal.call_count, 1)
        self.assertFalse(self.docker.rows["demo-mcp"]["running"])

    def test_full_inventory_roles(self):
        for i, label in enumerate(("demo-etcd", "demo-minio", "demo-seaweedfs-stage", "demo-caddy",
                                   "demo-ingestion-evidence-read", "demo-udp-evidence-read",
                                   "demo-gateway-operational-owner", "demo-ingestion", "demo-onboarding",
                                   "demo-semantic-cutover-xyz"), 11):
            base = "demo-udp" if i >= 18 else "demo-apisix"
            self.docker.rows[label] = dict(self.docker.rows[base], cid=f"{i:064x}", name=label)
        self.run_cycle("stop")
        self.run_cycle("start")
        self.assertEqual(sum(event[0]=="USR1" for event in self.docker.events), 5)

    def test_sudo_and_lock(self):
        # The outer sudo owns authentication. The CLI must never spawn a nested one.
        import sys
        from contextlib import ExitStack, redirect_stdout
        import io
        from unittest.mock import Mock
        lock = Mock()
        lock.LOCK_EX, lock.LOCK_NB = 2, 4
        def sudo(*argv):
            self.assertEqual(argv[:2], ("sudo", "-n"))
            with patch.object(sys, "argv", list(argv[2:])):
                return power.main("stop")
        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules, {"fcntl": lock}))
            stack.enter_context(patch.object(power.os, "geteuid", create=True, return_value=0))
            stack.enter_context(patch.object(power.os, "umask"))
            stack.enter_context(patch.object(power.os, "O_DIRECTORY", create=True, new=0))
            stack.enter_context(patch.object(power.os, "open", return_value=7))
            stack.enter_context(patch.object(power.os, "close"))
            for key in ("custody", "private_dir", "checked"):
                stack.enter_context(patch.object(power, key))
            stack.enter_context(patch.object(power, "STATE", self.directory))
            stack.enter_context(patch.object(power, "InventoryDocker", return_value=self.docker))
            stack.enter_context(patch.object(power, "Provider", return_value=self.provider))
            stack.enter_context(patch.object(Path, "read_text", return_value="boot-id"))
            result = SimpleNamespace(returncode=0, stdout=b"ActiveState=active\nResult=success\n")
            systemctl = stack.enter_context(patch.object(power_r3, "command", return_value=result))
            out = stack.enter_context(redirect_stdout(io.StringIO()))
            self.assertEqual(sudo("sudo", "-n", "ouf-spegni", "--prova"), 0)
            self.assertEqual(systemctl.call_count, 2)
            lock.flock.side_effect = BlockingIOError
            self.assertEqual(sudo("sudo", "-n", "ouf-spegni", "--prova"), 1)
            self.assertIn("altra operazione", out.getvalue())
            self.assertFalse(self.docker.events)

    def test_database_stuck(self):
        self.docker.stuck = "demo-postgres"
        with patch.object(power, "poweroff") as off:
            with self.assertRaises(Held):
                self.run_cycle("stop", machine=True)
            off.assert_not_called()
        self.docker.stuck = None
        self.run_cycle("stop")

    def test_unknown_or_historical(self):
        for label in ("other", "prev-udp", "before-udp", "retained-udp"):
            self.docker.rows["demo-prev"].update(name=label, running=True, status="running")
            with self.assertRaises(Held):
                self.run_cycle("stop")
        self.assertFalse(self.docker.events)

    def test_foreign_and_drift_before_any_start(self):
        self.run_cycle("stop")
        self.docker.rows["demo-prev"]["running"] = True
        with self.assertRaises(Held):
            self.run_cycle("start")
        self.docker.rows["demo-prev"]["running"] = False
        for key, value in (("image", "sha256:"+"b"*64), ("cid", "b"*64), ("cmd", ["java", "other"])):
            with patch.dict(self.docker.rows["demo-udp"], {key:value}), self.assertRaises(Held):
                self.run_cycle("start")
        path = self.directory / (power.read(self.directory / "stato.json")["id"]+".json")
        path.write_bytes(path.read_bytes()+b" ")
        with self.assertRaises(Held):
            self.run_cycle("start")
        self.assertFalse(any(e[0] == "start" for e in self.docker.events))

    def test_guard_docker_down_no_activation(self):
        def show(args, timeout):
            self.assertEqual(args[:2], [power.SYSTEMCTL, "show"])
            return SimpleNamespace(returncode=0, stdout=b"ActiveState=failed\nResult=exit-code\n")
        with patch.object(power_r3, "command", side_effect=show), patch.object(power_r3.time, "sleep"):
            with self.assertRaisesRegex(Held, "guard"):
                power_r3.daemon()

    def test_every_effect_interrupted(self):
        # A fresh process resumes from disk after each externally visible operation.
        def interrupt(event):
            raise KeyboardInterrupt
        self.docker.after = interrupt
        for action in ("stop", "start"):
            for _ in range(20):
                try:
                    self.run_cycle(action)
                except KeyboardInterrupt:
                    continue
                break
            else:
                self.fail("ripresa senza progresso")
        self.assertEqual(len(set(self.docker.events)), len(self.docker.events))
        self.assertEqual(len(self.docker.events), 15)

    def test_missing_run_and_readiness_block_next_level(self):
        self.run_cycle("stop")
        self.run_ready.return_value = False
        with self.assertRaises(Held):
            self.run_cycle("start")
        self.assertFalse(self.docker.rows["demo-udp"]["running"])
        self.run_ready.return_value = True
        self.application_ready.side_effect = lambda pid, probe, limit: "realms" in probe["path"]
        with self.assertRaises(Held):
            self.run_cycle("start")
        self.assertFalse(self.docker.rows["demo-mcp"]["running"])
        self.application_ready.side_effect = None
        self.run_cycle("start")
        self.assertEqual(self.docker.events.count(("USR1", "demo-udp")), 1)
