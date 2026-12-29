"""No daemon, sudo, host state or wall-clock sleeps."""
import copy
from contextlib import nullcontext
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from tools.platform_restart import identity, power, power_engine, power_r3
from tools.platform_restart.profile import GATE_LOOP, Held, canonical, sha


class PublicationTests(unittest.TestCase):
    def test_only_final_publication_newer_than_boot_by_metadata(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "ouf-udp-auth"
            path.mkdir()
            for name in (".token", "token.tmp", "token.part", "token~", "other"):
                (path / name).write_bytes(b"x")
            token = path / "token"
            with patch.object(power_engine, "boot_time", return_value=0, create=True):
                self.assertFalse(power_engine.run_ready(path))
            token.write_bytes(b"x")
            boot = token.stat().st_mtime - 60
            os.utime(token, (boot - 5, boot - 5))
            with patch.object(power_engine, "boot_time", return_value=boot, create=True), \
                    patch.object(Path, "open", side_effect=AssertionError("lettura del contenuto")):
                self.assertFalse(power_engine.run_ready(path))
                self.assertFalse(power_engine.run_ready(token))
                self.assertFalse(power_engine.run_ready(path / "token.tmp"))
                os.utime(token)
                self.assertTrue(power_engine.run_ready(token))
                self.assertTrue(power_engine.run_ready(path))


class FakeDocker:
    def __init__(self):
        self.rows = {}
        self.events = []
        self.after = lambda event: None
        self.forced = self.stuck = None
        for i, label in enumerate(("demo-postgres", "demo-keycloak", "demo-apisix", "demo-udp",
                                   "demo-mcp", "demo-chatbot", "side-a", "side-b", "demo-prev", "demo-etcd"), 1):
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
            for endpoint in row["networks"].values():
                endpoint["live"] = endpoint["static"]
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
            raise Held("R3 ha rifiutato stop (R3_TEST_DENIED)")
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
        self.executor = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.executor / "state").mkdir()
        self.modules = {}
        for module in ("udp", "mcp", "ingestion", "onboarding"):
            (self.executor / module).mkdir()
            self.modules[module] = dict(container="demo-" + module, journal=str(self.executor / module))
        (self.executor / "profile.json").write_bytes(canonical(dict(modules=self.modules)))
        self.enterContext(patch.object(identity, "EXECUTOR", self.executor, create=True))
        self.enterContext(patch.object(identity, "custody"))
        self.locks = self.enterContext(patch.object(identity, "release_locks", return_value=nullcontext()))
        self.secure = self.enterContext(patch.object(power, "secure_next_boot", return_value="OK"))
        self.now = 0
        self.logs = []
        self.docker = FakeDocker()
        self.provider = FakeProvider(self.docker)
        self.runner = "actions.runner.example.service"
        self.units = {
            unit: dict(active="active", enabled="enabled") for unit in
            (self.runner, "ouf-auth.timer", "ouf-live.service", "docker.service", "containerd.service")}
        self.units["ouf-old.service"] = dict(active="failed", enabled="enabled")
        system = patch.object(power, "SystemUnits", create=True)
        self.system = system.start().return_value
        self.addCleanup(system.stop)
        self.system.snapshot.side_effect = lambda: copy.deepcopy(self.units)
        self.system.busy.return_value = False
        def change(action, unit):
            self.units[unit]["active"] = "active" if action == "start" else "inactive"
        self.system.change.side_effect = change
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
        self.cycle = power.Cycle(self.directory, self.cfg, self.docker, self.provider, self.boot,
                                 self.logs.append, clock=lambda: self.now, sleep=self.sleep)
        return self.cycle.run(action, **args)

    def test_roundtrip_retries_and_no_secrets(self):
        with patch.object(power_r3, "command") as fake_sudo_systemctl, patch.object(power, "command") as host:
            host.return_value.returncode = 0
            self.run_cycle("stop", dry=True, machine=True)
            self.assertEqual(list(self.directory.iterdir()), [])
            self.assertFalse(self.docker.events)
            self.run_cycle("stop")
            with patch.object(power, "secure_next_boot", side_effect=lambda *a, poweroff=None: poweroff and poweroff()) as secure:
                self.run_cycle("stop", machine=True)
                self.assertIsNotNone(secure.call_args.kwargs["poweroff"])
            self.assertEqual(host.call_args_list[-1].args[0], [power.SYSTEMCTL, "--no-ask-password", "poweroff"])
            fake_sudo_systemctl.assert_not_called()
        self.assertEqual(self.docker.events, [("R3", "stop")] + [("stop", "demo-"+name) for name in
                         ("chatbot", "mcp", "udp", "apisix", "keycloak", "etcd", "postgres")])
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
        self.assertEqual(events[8:], [("start", "demo-postgres"), ("start", "demo-etcd"), ("start", "demo-keycloak"),
            ("start", "demo-apisix"), ("start", "demo-udp"), ("USR1", "demo-udp"),
            ("start", "demo-mcp"), ("USR1", "demo-mcp"), ("start", "demo-chatbot")])
        self.assertFalse(self.docker.rows["demo-prev"]["running"])
        for path in self.directory.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"ARGUMENT_PRIVATO", path.read_bytes())
        self.run_cycle("start", r3=True)
        self.run_cycle("start", r3=True)
        self.assertEqual(self.docker.events.count(("R3", "start")), 1)

    def test_quiescing_on_start_and_stop_and_intentional_absence_only(self):
        supervisor = power.SUPERVISOR
        self.units[supervisor] = dict(active="active", enabled="enabled")
        self.run_cycle("stop")
        self.boot = "boot2"
        self.units[supervisor].update(active="activating")
        del self.units["ouf-live.service"]
        with patch.object(self.provider, "closed", return_value="QUIESCING") as closed, \
                patch.object(power, "secure_next_boot", return_value="OK") as secure:
            self.run_cycle("start")
            self.assertEqual(secure.call_count, 2)
            secure.assert_called_with(self.provider, self.docker, self.directory, automatic=True)
            self.assertEqual(self.cycle.missing, ["ouf-live.service"])
            closed.return_value = "BLOCKED"
            secure.return_value = None
            self.run_cycle("start")
            self.assertIn(supervisor, self.cycle.missing)
            closed.return_value = "QUIESCING"
            secure.side_effect = Held("lock occupato")
            with patch.object(power, "command", return_value=SimpleNamespace(returncode=0)) as host:
                with self.assertRaisesRegex(Held, "lock occupato"):
                    self.run_cycle("stop", machine=True)
                host.assert_not_called()
            secure.reset_mock()
            secure.side_effect = None
            self.run_cycle("stop")
            secure.assert_called_with(self.provider, self.docker, self.directory)

    def test_refusal_and_counter_before_stop(self):
        self.provider.refuse = True
        before = copy.deepcopy(self.docker.rows)
        with self.assertRaisesRegex(Held, "R3_TEST_DENIED"):
            self.run_cycle("stop")
        self.assertEqual(self.docker.rows, before)
        self.assertFalse(self.docker.events)
        self.assertEqual(self.units[self.runner]["active"], "active")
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

    def test_abort_before_r3_stop_keeps_running_pair(self):
        self.provider.refuse = True
        with self.assertRaisesRegex(Held, "R3_TEST_DENIED"):
            self.run_cycle("stop")
        for _ in range(2):
            self.assertIn("R3 già acceso", self.run_cycle("start"))
        self.assertFalse(self.docker.events)

    def test_reverse_after_interrupted_r3_start(self):
        self.run_cycle("stop")
        def interrupt(event):
            if event == ("R3", "start"):
                raise KeyboardInterrupt
        self.docker.after = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_cycle("start", r3=True)
        self.docker.after = lambda event: None
        self.run_cycle("stop")
        self.assertEqual(self.docker.events.count(("R3", "stop")), 2)
        self.run_cycle("start", r3=True)
        self.assertEqual(self.docker.events.count(("R3", "start")), 2)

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
        def interrupt(event):
            if event == ("stop", "demo-keycloak"):
                raise KeyboardInterrupt
        self.docker.after = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_cycle("stop")
        with patch.object(power, "poweroff") as off:
            self.assertIn("chiuso di forza: demo-keycloak", self.run_cycle("stop", machine=True))
            off.assert_called_once()
        self.assertFalse(self.docker.rows["demo-postgres"]["running"])
        self.assertIn("demo-keycloak", power.read(self.directory / "stato.json")["forced"])
        self.assertIn("demo-keycloak", self.run_cycle("start"))

    def test_self_exit_after_plan(self):
        def die(event):
            if event == ("stop", "demo-chatbot"):
                self.docker.rows["demo-postgres"].update(running=False, status="exited", pid=0, exitCode=17)
        self.docker.after = die
        self.assertIn("chiuso di forza: demo-postgres", self.run_cycle("stop"))
        self.assertNotIn(("stop", "demo-postgres"), self.docker.events)
        self.run_cycle("start")

    def test_all_phases_actions_and_boot_changes(self):
        for phase in ("empty", "on", "stopping", "off", "starting"):
            for action in ("stop", "start"):
                for reboot in (False, True):
                    with self.subTest(phase=phase, action=action, reboot=reboot):
                        with tempfile.TemporaryDirectory() as work:
                            self.directory = Path(work)
                            self.boot = "first"
                            self.docker = FakeDocker()
                            self.provider = FakeProvider(self.docker)
                            self.units[self.runner]["active"] = "active"
                            def interrupt(event):
                                if event == ("stop", "demo-mcp") or event == ("start", "demo-udp"):
                                    raise KeyboardInterrupt
                            if phase == "stopping":
                                self.docker.after = interrupt
                                with self.assertRaises(KeyboardInterrupt):
                                    self.run_cycle("stop")
                            elif phase != "empty":
                                self.run_cycle("stop")
                                if phase == "starting":
                                    self.docker.after = interrupt
                                    with self.assertRaises(KeyboardInterrupt):
                                        self.run_cycle("start")
                                elif phase == "on":
                                    self.run_cycle("start")
                            self.docker.after = lambda event: None
                            self.docker.events.clear()
                            if reboot:
                                self.boot = "second"
                                if phase != "empty":
                                    for row in self.docker.rows.values():
                                        if row["running"]:
                                            row.update(running=False, pid=0, status="exited", exitCode=255)
                                    self.units[self.runner]["active"] = "active"
                            if phase == "empty" and action == "start":
                                with self.assertRaisesRegex(Held, "Fotografia assente"):
                                    self.run_cycle(action)
                                continue
                            result = self.run_cycle(action)
                            if reboot and phase == "on":
                                self.assertIn("chiuso di forza", result)
                            if not reboot and phase in ("on", "stopping") and action == "start":
                                self.assertNotIn(("USR1", "demo-udp"), self.docker.events)
                            if action == "stop":
                                self.assertFalse(any(r["running"] for r in self.docker.rows.values()))
                                self.run_cycle("start")
                            self.assertEqual(sum(r["running"] for r in self.docker.rows.values()), 7)
                            self.assertEqual(self.units[self.runner]["active"], "active")
                            self.assertEqual(power.read(self.directory / "stato.json")["boot"], self.boot)

    def test_busy_before_any_effect(self):
        self.system.busy.return_value = True
        with self.assertRaisesRegex(Held, "Runner.Worker"):
            self.run_cycle("stop")
        self.assertFalse(self.docker.events)
        self.system.change.assert_not_called()
        self.assertFalse(list(self.directory.iterdir()))

    def test_worker_in_nested_cgroup_and_systemctl_projection(self):
        from tools.platform_restart import power_units
        group = self.directory / "system.slice" / self.runner / "sub"
        group.mkdir(parents=True)
        (group.parent / "cgroup.procs").write_text("")
        (group / "cgroup.procs").write_text("123\n")
        proc = self.directory / "123"
        proc.mkdir()
        (proc / "comm").write_text("Runner.Worker\n")
        raw = (f"Id={self.runner}\nActiveState=active\nUnitFileState=enabled\n"
               f"ControlGroup=/system.slice/{self.runner}\n\n"
               "Id=ouf-one.timer\nActiveState=failed\nUnitFileState=disabled\n")
        with patch.object(power_units, "command", return_value=SimpleNamespace(returncode=0, stdout=raw.encode())):
            system = power_units.SystemUnits(cgroups=self.directory, proc=self.directory)
            self.assertEqual(system.snapshot()["ouf-one.timer"], dict(active="failed", enabled="disabled"))
            self.assertTrue(system.busy(self.runner))
            (proc / "comm").write_text("Runner.Listener\n")
            self.assertFalse(system.busy(self.runner))

    def test_native_refusal_code(self):
        self.provider.cfg.update(install="test", wrapper="test")
        self.provider.pins = dict(P="x", DOCKER_SHA="x", NFT_SHA="x")
        denied = SimpleNamespace(returncode=1, stdout=b'{"status":"HELD","reason":"R3_STOP_DENIED"}')
        with patch.object(power_r3, "checked", return_value="x"), patch.object(power_r3, "command", return_value=denied), \
                patch.object(self.provider, "invoke", power_r3.Provider.invoke.__get__(self.provider)):
            with self.assertRaisesRegex(Held, "R3_STOP_DENIED"):
                self.run_cycle("stop")
        self.assertFalse(self.docker.events)

    def test_native_denied_apply_before_claim_allows_reversal(self):
        invoke = self.provider.invoke
        self.provider.cfg.update(install="test", wrapper="test")
        self.provider.pins = dict(P="x", DOCKER_SHA="x", NFT_SHA="x")
        denied = SimpleNamespace(returncode=1, stdout=canonical(dict(
            status="HELD", reason="R3_NOT_ALLOWED", doNotRerunApply=False, **power_r3.COUNTERS)))
        def refuse_apply(action, output, digest=None):
            if digest:
                return power_r3.Provider.invoke(self.provider, action, output, digest)
            return invoke(action, output)
        with patch.object(power_r3, "checked", return_value="x"), patch.object(power_r3, "command", return_value=denied), \
                patch.object(self.provider, "invoke", side_effect=refuse_apply):
            with self.assertRaisesRegex(Held, "R3_NOT_ALLOWED"):
                self.run_cycle("stop")
        self.assertIn("R3 già acceso", self.run_cycle("start"))
        self.assertFalse(self.docker.events)

    def test_units_runner_timer_and_missing(self):
        self.run_cycle("stop", dry=True)
        self.system.change.assert_not_called()
        self.run_cycle("stop")
        self.system.change.assert_called_once_with("stop", self.runner)
        photo = power.read(self.directory / (self.cycle.state["id"]+".json"))
        self.assertEqual(photo["units"]["docker.service"], dict(active="active", enabled="enabled"))
        self.units["ouf-auth.timer"]["active"] = "inactive"
        del self.units["ouf-live.service"]
        self.units["containerd.service"]["enabled"] = "disabled"
        def refresh():
            if self.now >= 5:
                self.units["ouf-auth.timer"]["active"] = "active"
            return copy.deepcopy(self.units)
        self.system.snapshot.side_effect = refresh
        self.assertIn("piattaforma accesa, mancano: containerd.service, ouf-live.service", self.run_cycle("start"))
        self.assertGreaterEqual(self.now, 5)
        self.assertTrue(self.cycle.missing)
        self.assertEqual(self.cycle.state["phase"], "on")
        self.assertEqual(self.system.change.call_count, 2)
        self.system.change.assert_called_with("start", self.runner)
        self.assertTrue(self.docker.rows["demo-chatbot"]["running"])

    def test_runner_start_failure_is_degraded_and_retriable(self):
        self.run_cycle("stop")
        with patch.object(self.system, "change", side_effect=Held("start refused")):
            self.assertIn("piattaforma accesa, mancano: " + self.runner, self.run_cycle("start"))
        events = self.docker.events.copy()
        self.assertIn("OK", self.run_cycle("start"))
        self.assertEqual(events, self.docker.events)

    def test_open_gate_skips_volatile_start_precondition(self):
        self.run_cycle("stop")
        self.run_cycle("start")
        self.run_ready.return_value = False
        events = self.docker.events.copy()
        self.run_cycle("start")
        self.assertEqual(events, self.docker.events)

    def test_timer_timeout_and_inactive_runner(self):
        self.units[self.runner]["active"] = "inactive"
        self.run_cycle("stop")
        self.units["ouf-auth.timer"]["active"] = "failed"
        self.assertIn("piattaforma accesa, mancano: ouf-auth.timer", self.run_cycle("start"))
        self.assertLessEqual(self.now, self.cfg["runSeconds"])
        self.system.change.assert_not_called()

    def test_storage_network_survives_power_cycle(self):
        row = self.docker.rows["demo-udp"]
        binding = dict(live="10.8.0.63", static="10.8.0.63")
        row["networks"]["files"] = binding
        self.run_cycle("stop")
        binding["live"] = None
        del row["networks"]["files"]
        with self.assertRaises(Held):
            self.run_cycle("start")
        row["networks"]["files"] = binding
        self.run_cycle("start")
        self.assertEqual(binding["live"], "10.8.0.63")

    def test_stable_network_only_and_oom(self):
        self.run_cycle("stop")
        row = self.docker.rows["demo-udp"]
        row.update(aliases={"net": []}, oom=True, exitCode=0)
        row["networks"]["net"]["live"] = None
        with patch.dict(row["networks"]["net"], static="192.0.2.88"), self.assertRaises(Held):
            self.run_cycle("start")
        self.assertIn("chiuso di forza: demo-udp", self.run_cycle("start"))

    def test_external_gate_and_changed_generation(self):
        self.run_cycle("stop")
        row = self.docker.rows["demo-udp"]
        row.update(opened=False, status="running", running=True, pid=301, startedAt="alien")
        # A shell started outside Power can belong to A2. Even a stop would
        # interfere with its migration. Only Power's own start can be resumed.
        events = len(self.docker.events)
        self.assertIn("cancello", self.run_cycle("start"))
        self.assertFalse(any(name == "demo-udp" for _, name in self.docker.events[events:]))
        self.assertEqual(row["startedAt"], "alien")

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
        original = self.docker.command
        def lost(verb, sig, cid, deadline):
            if self.docker.find(cid)["name"] == "demo-udp":
                raise Held("DOCKER_TIMEOUT")
            original(verb, sig, cid, deadline)
        with patch.object(self.docker, "command", side_effect=lost) as signal:
            self.assertIn("SIGNAL_UNCONFIRMED", self.run_cycle("start"))
            self.assertEqual(signal.call_count, 2)
        self.assertTrue(self.docker.rows["demo-mcp"]["opened"])
        self.assertTrue(self.cycle.state["starts"][self.docker.rows["demo-udp"]["cid"]]["signal"])
        old = self.docker.rows["demo-udp"]["startedAt"]
        self.run_cycle("start")
        self.assertNotEqual(self.docker.rows["demo-udp"]["startedAt"], old)
        self.assertEqual(self.docker.events.count(("USR1", "demo-udp")), 1)

    def test_full_inventory_roles(self):
        for i, label in enumerate(("demo-minio", "demo-seaweedfs-stage", "demo-caddy",
                                   "demo-ingestion-evidence-read", "demo-udp-evidence-read",
                                   "demo-gateway-operational-owner", "demo-ingestion", "demo-onboarding",
                                   "demo-semantic-cutover-xyz"), 12):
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
            real_open = power.os.open
            stack.enter_context(patch.object(power.os, "open", side_effect=lambda path, *a, **kw:
                                7 if path == power.ROOT else real_open(path, *a, **kw)))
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
            with patch.object(power, "publish") as publish:
                self.assertEqual(sudo("sudo", "-n", "ouf-spegni", "--fotografa"), 0)
                self.assertIn("OK fotografia aggiornata, nessun servizio arrestato", out.getvalue().splitlines()[-1])
                self.assertEqual(publish.call_args.args[0], self.directory / "stato.json")
                publish.reset_mock()
                self.docker.rows["demo-udp"]["opened"] = False
                self.assertEqual(sudo("sudo", "-n", "ouf-spegni", "--fotografa"), 1)
                self.assertIn("FERMO demo-udp", out.getvalue().splitlines()[-1])
                publish.assert_not_called()
                self.assertIn("Se manca corrente con R3 attivo", out.getvalue())
            lock.flock.side_effect = BlockingIOError
            self.assertEqual(sudo("sudo", "-n", "ouf-spegni", "--prova"), 1)
            self.assertIn("altra operazione", out.getvalue())
            self.assertFalse(self.docker.events)

    def test_cli_degraded_exit(self):
        import sys
        from contextlib import ExitStack, redirect_stdout
        import io
        from unittest.mock import Mock
        self.run_cycle("stop")
        del self.units["ouf-live.service"]
        lock = Mock(LOCK_EX=2, LOCK_NB=4)
        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules, {"fcntl": lock}))
            stack.enter_context(patch.object(sys, "argv", ["ouf-accendi"]))
            stack.enter_context(patch.object(power.os, "geteuid", create=True, return_value=0))
            stack.enter_context(patch.object(power.os, "umask"))
            stack.enter_context(patch.object(power.os, "O_DIRECTORY", create=True, new=0))
            real_open = power.os.open
            stack.enter_context(patch.object(power.os, "open", side_effect=lambda path, *a, **kw:
                                7 if path == power.ROOT else real_open(path, *a, **kw)))
            stack.enter_context(patch.object(power.os, "close"))
            for key in ("custody", "private_dir", "checked", "daemon", "publish"):
                stack.enter_context(patch.object(power, key))
            stack.enter_context(patch.object(power, "STATE", self.directory))
            stack.enter_context(patch.object(power, "InventoryDocker", return_value=self.docker))
            stack.enter_context(patch.object(power, "Provider", return_value=self.provider))
            stack.enter_context(patch.object(Path, "read_text", return_value="boot-id"))
            out = stack.enter_context(redirect_stdout(io.StringIO()))
            self.assertEqual(power.main("start"), 1)
            self.assertIn("piattaforma accesa, mancano: ouf-live.service", out.getvalue().splitlines()[-1])
            self.docker.rows["demo-etcd"].update(status="exited", pid=0, running=False)
            self.docker.rows["demo-apisix"].update(status="exited", pid=0, running=False)
            with patch.object(self.docker, "change", side_effect=Held("DOCKER_COMMAND_FAILED")) as start:
                self.assertEqual(power.main("start"), 1)
                self.assertEqual(start.call_count, 2)
            last = out.getvalue().splitlines()[-1]
            self.assertIn("piattaforma accesa in parte, mancano:", last)
            self.assertIn("demo-apisix (non avviato perché aspetta demo-etcd)", last)
            self.assertIn("ouf-live.service", last)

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
        for key, value in (("image", "sha256:"+"b"*64), ("cmd", ["java", "other"])):
            with patch.dict(self.docker.rows["demo-udp"], {key:value}), self.assertRaises(Held):
                self.run_cycle("start")
        path = self.directory / (power.read(self.directory / "stato.json")["id"]+".json")
        path.write_bytes(path.read_bytes()+b" ")
        with self.assertRaises(Held):
            self.run_cycle("start")
        self.assertFalse(any(e[0] == "start" for e in self.docker.events))

    def test_token_consumers_wait_for_the_public_entrance(self):
        """28/12/2026, VPS. Token jobs reach Keycloak through Caddy, consumers started before it waited in vain."""
        cfg = power.read(power.CONFIG)
        order = [r[0] for r in cfg["roles"]]
        for consumer in ("(?:udp|ingestion)-evidence-read", "gateway-operational-owner", "onboarding", "udp", "ingestion"):
            for producer in ("keycloak", "caddy"):
                self.assertIn(producer, cfg["dependencies"][consumer])
                self.assertLess(order.index(producer), order.index(consumer))
        for label, needs in cfg["dependencies"].items():
            for need in needs:
                self.assertLess(order.index(need), order.index(label), f"{label} prima di {need}")

    def test_updated_order_accepts_the_photograph_of_the_old_one(self):
        """28/12/2026. The corrected order must not refuse the photograph left on the server."""
        for phase in ("on", "off"):
            with self.subTest(phase=phase):
                self.setUp()
                self.run_cycle("stop")
                if phase == "on":
                    self.run_cycle("start")
                roles = self.cfg["roles"]
                roles.insert(0, roles.pop([r[0] for r in roles].index("caddy")))
                self.assertIn("OK", self.run_cycle("stop" if phase == "on" else "start"))

    def test_old_order_twice_even_after_partial_start(self):
        for partial in (False, True):
            with self.subTest(partial=partial):
                self.setUp()
                for i, label in enumerate(("demo-caddy", "demo-udp-evidence-read"), 20):
                    self.docker.rows[label] = dict(self.docker.rows["demo-apisix"], name=label, cid=f"{i:064x}")
                roles = self.cfg["roles"]
                roles.insert(5, roles.pop(7))
                self.run_cycle("stop")
                path = self.directory / (self.cycle.state["id"] + ".json")
                before = path.read_bytes()
                roles.insert(7, roles.pop(5))
                self.boot = "new"
                self.cfg["runSeconds"] = 1
                self.run_ready.return_value = not partial
                self.assertIn("in parte" if partial else "OK", self.run_cycle("start"))
                self.run_ready.return_value = True
                self.assertIn("OK", self.run_cycle("start"))
                self.assertEqual(path.read_bytes(), before)
                starts = [name for op, name in self.docker.events if op == "start"]
                self.assertLess(starts.index("demo-caddy"), starts.index("demo-udp-evidence-read"))

    def test_changed_container_is_local_and_refresh_is_read_only_on_services(self):
        self.run_cycle("stop")
        self.boot = "new"
        row = self.docker.rows["demo-etcd"]
        row["cid"] = "e"*64
        result = self.run_cycle("start")
        for fragment in ("demo-etcd", "demo-apisix", "ouf-spegni --fotografa"):
            self.assertIn(fragment, result)
        self.assertTrue(self.docker.rows["demo-mcp"]["opened"])
        self.assertFalse(row["running"] or self.docker.rows["demo-apisix"]["running"])
        before = (self.directory / "stato.json").read_bytes()
        with self.assertRaises(Held):
            self.run_cycle("photo")
        for name in ("demo-etcd", "demo-apisix"):
            self.docker.rows[name].update(running=True, status="running", pid=42)
        events = list(self.docker.events)
        self.system.change.reset_mock()
        self.secure.reset_mock()
        self.tcp_ready.return_value = False
        with self.assertRaises(Held):
            self.run_cycle("photo")
        self.tcp_ready.return_value = True
        self.docker.rows["demo-udp"]["opened"] = False
        with self.assertRaises(Held):
            self.run_cycle("photo")
        self.docker.rows["demo-udp"]["opened"] = True
        self.assertEqual(before, (self.directory / "stato.json").read_bytes())
        self.assertIn("OK fotografia aggiornata", self.run_cycle("photo"))
        self.assertEqual(self.cycle.state["phase"], "on")
        self.assertEqual(self.cycle.expected["demo-etcd"]["cid"], row["cid"])
        self.assertEqual(len(self.cycle.peers), 2)
        self.assertEqual(self.docker.events, events)
        self.system.change.assert_not_called()
        self.secure.assert_not_called()
        self.assertIn("OK", self.run_cycle("start"))

    def test_photo_rejects_lost_units_and_process_changes(self):
        self.run_cycle("stop")
        self.run_cycle("start")
        before = (self.directory / "stato.json").read_bytes()
        self.units[self.runner]["active"] = "inactive"
        with self.assertRaisesRegex(Held, self.runner):
            self.run_cycle("photo")
        self.units[self.runner]["active"] = "active"
        def changed(*args):
            self.docker.rows["demo-postgres"]["pid"] += 1
            return True
        self.tcp_ready.side_effect = changed
        with self.assertRaisesRegex(Held, "demo-postgres"):
            self.run_cycle("photo")
        self.assertEqual(before, (self.directory / "stato.json").read_bytes())

    def test_renamed_role_is_never_adopted_on_boot(self):
        self.run_cycle("stop")
        previous = self.docker.rows.pop("demo-etcd")
        self.docker.rows["other-etcd"] = dict(previous, name="other-etcd", running=True,
                                               status="running", pid=42, cid="b"*64)
        result = self.run_cycle("start")
        self.assertIn("demo-etcd", result)
        self.assertIn("demo-apisix", result)
        self.assertTrue(self.docker.rows["demo-udp"]["opened"])
        self.assertFalse(any(name == "other-etcd" for _, name in self.docker.events))
        self.docker.rows["demo-apisix"].update(running=True, status="running", pid=43)
        self.assertIn("OK", self.run_cycle("photo"))
        self.assertIn("OK", self.run_cycle("start"))

    def test_gate_changed_before_signal_is_local(self):
        self.run_cycle("stop")
        original = self.docker.gate_state
        def race(step, gate, deadline):
            record = self.cycle.state["starts"].get(step["observation"]["cid"], {})
            if step["containerName"] == "demo-udp" and record.get("signal"):
                return ("unowned", 456), "armed"
            return original(step, gate, deadline)
        self.docker.gate_state = race
        self.assertIn("demo-udp", self.run_cycle("start"))
        self.assertNotIn(("USR1", "demo-udp"), self.docker.events)
        self.assertIn(("USR1", "demo-mcp"), self.docker.events)

    def test_release_gated_or_pending_leaves_gate_to_owner(self):
        self.run_cycle("stop")
        row = self.docker.rows["demo-udp"]
        row.update(opened=False, status="running", running=True, pid=301, startedAt="alien")
        transaction = self.executor / "udp" / ("a"*64)
        transaction.mkdir()
        (transaction / "plan.json").write_bytes(canonical(dict(module="udp")))
        (transaction / "receipt.json").write_bytes(canonical(dict(status="GATED")))
        events = len(self.docker.events)
        self.assertIn("RELEASE_TRANSACTION_OPEN", self.run_cycle("start"))
        self.assertTrue(self.locks.called)
        self.assertTrue(self.docker.rows["demo-mcp"]["opened"])
        self.assertFalse(any(name == "demo-udp" for _, name in self.docker.events[events:]))
        row.update(running=False, status="exited", pid=0)
        self.assertIn("RELEASE_TRANSACTION_OPEN", self.run_cycle("start"))
        self.assertFalse(row["running"])
        row.update(running=True, status="running", pid=301, opened=True)
        with self.assertRaisesRegex(Held, "RELEASE_TRANSACTION_OPEN"):
            self.run_cycle("photo")

    def test_semantic_marker_and_missing_executor_fail_closed(self):
        label = "demo-semantic-cutover-xyz"
        self.docker.rows[label] = dict(self.docker.rows["demo-udp"], name=label, cid="c"*64)
        self.run_cycle("stop")
        (self.executor / "state" / "forward-stage").touch()
        self.assertIn("RELEASE_TRANSACTION_OPEN", self.run_cycle("start"))
        self.assertFalse(self.docker.rows[label]["running"])
        self.assertTrue(self.docker.rows["demo-mcp"]["opened"])
        (self.executor / "state" / "forward-stage").unlink()
        run = self.executor / "state" / "3"
        run.mkdir()
        (run / "approvals").write_bytes(canonical(["apply"]))
        (run / "plan.review").write_bytes(canonical(dict(request=dict(direction="forward"))))
        self.assertIn("RELEASE_TRANSACTION_OPEN", self.run_cycle("start"))
        self.assertFalse(self.docker.rows[label]["running"])
        self.locks.side_effect = FileNotFoundError
        self.assertIn("RELEASE_JOURNAL_UNVERIFIED", self.run_cycle("start"))
        self.assertFalse(self.docker.rows[label]["running"])

    def test_orphan_migration_review_is_not_an_empty_release_history(self):
        self.run_cycle("stop")
        run = self.executor / "state" / "9"
        run.mkdir()
        (run / "approvals").write_bytes(canonical(["migrate"]))
        request = dict(operation="module-release", module="udp", phase="migrate", run="9")
        (run / "migrate.review").write_bytes(canonical(dict(request=request)))
        self.assertIn("RELEASE_TRANSACTION_OPEN", self.run_cycle("start"))
        self.assertNotIn(("start", "demo-udp"), self.docker.events)
        self.assertIn(("USR1", "demo-mcp"), self.docker.events)

    def test_release_lock_held_through_signal_and_completed_receipt(self):
        from contextlib import contextmanager
        # Take the last good photo before an interrupted pointer publication.
        # Stop itself now needs a proven head, just like start and refresh.
        self.run_cycle("stop")
        state = self.executor / "state"
        run = state / "4"
        run.mkdir()
        plan = dict(module="udp", operation="module-release", oldCid="a"*64)
        digest = sha(canonical(plan))
        tx = self.executor / "udp" / digest
        tx.mkdir()
        receipt = dict(operation="module-release", predecessorCid="a"*64, planSha256=digest,
                       successorCid=self.docker.rows["demo-udp"]["cid"], successorFrameSha256="b"*64,
                       status="READY", readiness="UP")
        request = dict(operation="module-release", module="udp", phase="apply", digest=digest, run="4")
        for path, data in ((tx / "plan.json", plan), (tx / "receipt.json", receipt),
                           (run / "approvals", ["apply"]), (run / "plan", dict(plan=plan, planSha256=digest)),
                           (run / "apply.review", dict(request=request, review="e"*64)),
                           (run / "apply.result", receipt)):
            path.write_bytes(canonical(data))
        self.assertIn("RELEASE_TRANSACTION_OPEN", self.run_cycle("start"))
        self.assertFalse(self.docker.rows["demo-udp"]["running"])
        (state / "module-udp.ready").write_bytes(canonical(dict(run="4", phase="apply", planSha256=digest)))
        with patch.dict(self.modules["udp"], receiptSigning={}):
            (self.executor / "profile.json").write_bytes(canonical(dict(modules=self.modules)))
            self.assertIn("RELEASE_", self.run_cycle("start"))
            self.assertFalse(self.docker.rows["demo-udp"]["running"])
        (self.executor / "profile.json").write_bytes(canonical(dict(modules=self.modules)))
        held = []
        @contextmanager
        def lock(_):
            held.append(True)
            try:
                yield
            finally:
                held.pop()
        self.locks.side_effect = lock
        self.docker.after = lambda event: self.assertTrue(held) if event[1] == "demo-udp" else None
        self.assertIn("OK", self.run_cycle("start"))
        self.assertIn(("USR1", "demo-udp"), self.docker.events)
        self.assertFalse(held)

    def test_refresh_rechecks_health_before_publish(self):
        self.run_cycle("stop")
        self.run_cycle("start")
        original = (self.directory / "stato.json").read_bytes()
        def late_exit():
            if self.system.snapshot.call_count == 2:
                self.docker.rows["demo-udp"].update(running=False, status="exited", pid=0)
            return copy.deepcopy(self.units)
        self.system.snapshot.reset_mock()
        self.system.snapshot.side_effect = late_exit
        with self.assertRaisesRegex(Held, "demo-udp"):
            self.run_cycle("photo")
        self.assertEqual(original, (self.directory / "stato.json").read_bytes())

    def test_stop_interrupted_after_r3_still_secures_guard(self):
        def interrupt(event):
            if event == ("R3", "stop"):
                raise KeyboardInterrupt
        self.docker.after = interrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_cycle("stop")
        self.secure.assert_called_once_with(self.provider, self.docker, self.directory)
        self.assertEqual(self.docker.events, [("R3", "stop")])
        self.assertIn("OK", self.run_cycle("stop"))
        self.assertEqual(self.docker.events.count(("R3", "stop")), 1)

    def test_automatic_retry_after_regular_stop_during_failed_probe(self):
        self.run_cycle("stop")
        self.boot = "new"
        self.cfg["readySeconds"] = 2
        def stopped(pid, probe, limit):
            if probe["path"] == "/health/ready":
                self.docker.rows["demo-mcp"].update(status="exited", pid=0, running=False, exitCode=143)
                return False
            return True
        self.application_ready.side_effect = stopped
        self.run_cycle("start", automatic=True)
        self.application_ready.side_effect = None
        self.run_cycle("start", automatic=True)
        self.assertFalse(self.docker.rows["demo-mcp"]["running"])
        self.assertEqual(self.docker.events.count(("start", "demo-mcp")), 1)
        self.assertIn("OK", self.run_cycle("start"))

    def test_automatic_retry_respects_clean_stop_and_runner_until_reboot(self):
        self.run_cycle("stop")
        self.boot = "new"
        self.units["ouf-auth.timer"]["active"] = "inactive"
        self.cfg["runSeconds"] = 1
        self.assertIn("ouf-auth.timer", self.run_cycle("start", automatic=True))
        self.units[self.runner]["active"] = "inactive"
        self.units["ouf-auth.timer"]["active"] = "active"
        udp = self.docker.rows["demo-udp"]
        udp.update(running=False, status="exited", pid=0, exitCode=143)
        for _ in range(2):
            self.run_cycle("start", automatic=True)
            self.assertFalse(udp["running"])
            self.assertEqual(self.units[self.runner]["active"], "inactive")
        self.boot = "another"
        self.assertIn("OK", self.run_cycle("start", automatic=True))
        self.assertTrue(udp["running"])
        self.assertEqual(self.units[self.runner]["active"], "active")

    def test_clean_stop_during_start_is_not_reversed_by_second_pass(self):
        self.run_cycle("stop")
        self.boot = "new"
        def stop(event):
            if event == ("start", "demo-chatbot"):
                self.docker.rows["demo-udp"].update(running=False, status="exited", pid=0, exitCode=0)
        self.docker.after = stop
        self.run_cycle("start", automatic=True)
        self.assertFalse(self.docker.rows["demo-udp"]["running"])
        self.assertEqual(self.docker.events.count(("start", "demo-udp")), 1)

    def test_final_probe_and_process_after_timer_wait(self):
        self.run_cycle("stop")
        self.units["ouf-auth.timer"]["active"] = "inactive"
        def refresh():
            if self.now >= 5:
                self.units["ouf-auth.timer"]["active"] = "active"
                self.docker.rows["demo-etcd"].update(running=False, status="exited", pid=0, exitCode=17)
            return copy.deepcopy(self.units)
        self.system.snapshot.side_effect = refresh
        self.application_ready.side_effect = lambda pid, probe, limit: self.now < 5 or probe["path"] != "/health/ready"
        result = self.run_cycle("start")
        for name in ("demo-etcd", "demo-mcp"):
            self.assertIn(name, result)
            self.assertIn(name, self.cycle.missing)
        self.assertEqual(self.cycle.state["phase"], "starting")

    def test_secure_before_ordinary_operations_and_check_again_at_end(self):
        with patch.object(self.provider, "closed", return_value="QUIESCED"):
            counts = []
            self.secure.side_effect = lambda *a, **kw: counts.append(len(self.docker.events))
            self.run_cycle("stop")
            self.assertEqual(counts, [1, len(self.docker.events)])
            counts.clear()
            before = len(self.docker.events)
            self.run_cycle("start")
            self.assertEqual(counts, [before, len(self.docker.events)])

    def test_systemd_unbounded_backoff_and_missing_photo_visible(self):
        unit = (power.CONFIG.parent / "systemd/ouf-accendi.service").read_text()
        for line in ("StartLimitIntervalSec=0", "Restart=on-failure", "RestartSec=5min",
                     "RestartSteps=4", "RestartMaxDelaySec=1h"):
            self.assertIn(line, unit.splitlines())
        self.assertNotIn("ConditionPathExists", unit)
        with self.assertRaisesRegex(Held, "Fotografia assente"):
            self.run_cycle("start", automatic=True)

    def test_scheduled_start_preserves_general_stop_before_checking_docker(self):
        import sys
        from unittest.mock import Mock
        self.run_cycle("stop")
        self.enterContext(patch.dict(sys.modules, {"fcntl": Mock(LOCK_EX=2, LOCK_NB=4)}))
        self.enterContext(patch.object(sys, "argv", ["ouf-accendi", "--avvio"]))
        self.enterContext(patch.object(power.os, "geteuid", create=True, return_value=0))
        self.enterContext(patch.object(power.os, "umask"))
        self.enterContext(patch.object(power.os, "O_DIRECTORY", create=True, new=0))
        self.enterContext(patch.object(power.os, "open", return_value=7))
        self.enterContext(patch.object(power.os, "close"))
        self.enterContext(patch.object(power, "custody"))
        self.enterContext(patch.object(power, "private_dir"))
        self.enterContext(patch.object(power, "STATE", self.directory))
        self.enterContext(patch.object(Path, "read_text", return_value=self.boot))
        with patch.object(power, "daemon") as daemon, patch("builtins.print"):
            self.assertEqual(power.main("start"), 0)
            daemon.assert_not_called()

    def test_ordinary_termination_is_not_forced(self):
        row = dict(name="x", status="exited", running=False, pid=0, oom=False)
        self.assertFalse(power_engine.check_exit(dict(row, exitCode=143)))
        self.assertTrue(power_engine.check_exit(dict(row, exitCode=137)))

    def test_guard_state_after_a_real_reboot(self):
        """28/12/2026, VPS. After the boot the supervisor left the lease in QUIESCING."""
        from contextlib import nullcontext
        from tools.platform_restart import power_r3
        from tools.semantic_lease_kernel_migration import boot_dispatcher as boot
        digest = "a" * 64
        journal = dict(bind=1, leaseAuthorized=False, startAuthorized=False, state="QUIESCING")
        owner = dict(commonLockFile="lock", journalFile="journal", kernel=dict(tableName="t"), binding=dict(bind=1),
                     nftPath="nft", nftSha256=digest)
        documents = dict(profile=dict(coordinatedConfiguration="owner", coordinatedConfigurationHash=digest,
                                      bootConfiguration="conf", bootConfigurationHash=digest),
                         owner=owner, journal=journal,
                         conf=dict(kernel=owner["kernel"], lockFile="lock", nftPath="nft", expectedFootprint="same"))
        provider = power_r3.Provider.__new__(power_r3.Provider)
        provider.cfg, provider.say = dict(pointer="pointer"), lambda _: None
        provider.pins = dict(files={"tools/semantic_lease_kernel_migration/" + file: digest
                                    for file in ("boot_dispatcher.py", "boot_runner_v2.py")})
        sealed = (dict(observerHash=digest), dict(generation=2, bootProfile=dict(path="profile", sha256=digest)))
        sealed[1].update(configurationHash=digest, schema="ouf.semantic-lease-kernel-generation.v1", directory="g2",
                         closure={"runner": digest}, runner="runner")
        fakes = dict(sealed_receipt=lambda _: sealed, private=lambda path, *_: path, lock=lambda _: nullcontext(),
                     document=lambda path: dict(documents[path]), tables=lambda *_: {}, empty=lambda _: None,
                     stable=lambda x: x, digest=lambda _: "same", observe=lambda _: None)
        with patch.multiple(boot, **fakes):
            for state in ("QUIESCED", "BLOCKED", "QUIESCING"):
                journal["state"] = state
                provider.closed(blocked=True)
            for state in ("BLOCKED", "QUIESCING"):  # right after our own stop only QUIESCED is a proof
                journal["state"] = state
                with self.assertRaisesRegex(Held, state):
                    provider.closed()
            for state in ("LEASE_READY", "LEASE_UPDATING"):
                journal["state"] = state
                with self.assertRaisesRegex(Held, state):
                    provider.closed(blocked=True)
            journal.update(state="QUIESCING", leaseAuthorized=True)
            with self.assertRaisesRegex(Held, "autorizzazioni"):
                provider.closed(blocked=True)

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
        self.assertEqual(len(self.docker.events), 17)

    def test_missing_run_and_readiness_isolate_only_consumer(self):
        self.cfg.update(runSeconds=3, readySeconds=2)
        self.docker.rows["demo-udp"]["mounts"] = [["bind", "/run/ouf-udp-auth", "/auth", False]]
        self.run_cycle("stop")
        self.run_ready.return_value = False
        self.assertIn("ouf-policy-token@udp.service", self.run_cycle("start"))
        self.assertFalse(self.docker.rows["demo-udp"]["running"])
        self.assertTrue(self.docker.rows["demo-mcp"]["running"])
        self.run_ready.return_value = True
        self.application_ready.side_effect = lambda pid, probe, limit: "realms" in probe["path"]
        result = self.run_cycle("start")
        for name in ("demo-mcp", "demo-udp"):
            self.assertIn(name, result)
        self.application_ready.side_effect = None
        self.assertIn("OK", self.run_cycle("start"))
        self.assertEqual(self.docker.events.count(("USR1", "demo-udp")), 1)

    def test_failed_database_only_blocks_consumers_and_is_relaunchable(self):
        self.run_cycle("stop")
        change = self.docker.change
        def fail(action, cid, deadline):
            if self.docker.find(cid)["name"] == "demo-postgres":
                self.docker.event("failed", "demo-postgres")
                raise Held("DOCKER_COMMAND_FAILED")
            change(action, cid, deadline)
        with patch.object(self.docker, "change", fail):
            result = self.run_cycle("start", r3=True)
        self.assertIn("piattaforma accesa in parte, mancano:", result)
        self.assertIn("DOCKER_COMMAND_FAILED", result)
        self.assertIn("non avviato perché aspetta demo-postgres", result)
        self.assertEqual(self.cycle.state["phase"], "starting")
        self.assertTrue(self.cycle.missing)
        self.assertEqual(self.docker.events[8:], [("failed", "demo-postgres"), ("start", "demo-etcd"),
                         ("start", "demo-apisix"),
                         ("start", "demo-chatbot"), ("failed", "demo-postgres")])
        for label in ("demo-keycloak", "demo-udp", "demo-mcp"):
            self.assertIn(label, result)
        self.assertIn("OK", self.run_cycle("start"))
        self.assertEqual(self.docker.events.count(("start", "demo-chatbot")), 1)

    def test_second_pass_recovers_only_failed_branch(self):
        self.run_cycle("stop")
        def exit_once(event):
            if event == ("start", "demo-postgres"):
                self.docker.rows["demo-postgres"].update(running=False, pid=0, status="exited", exitCode=17)
                self.docker.after = lambda _: None
        self.docker.after = exit_once
        self.assertIn("OK", self.run_cycle("start"))
        self.assertEqual([name for op, name in self.docker.events if op == "start"],
                         ["demo-postgres", "demo-etcd", "demo-apisix", "demo-chatbot", "demo-postgres",
                          "demo-keycloak", "demo-udp", "demo-mcp"])

    def test_final_http_failure_without_docker_health(self):
        self.cfg.update(readySeconds=2)
        self.run_cycle("stop")
        self.application_ready.side_effect = lambda pid, probe, limit: (
            probe["path"] != "/health/ready" or not self.docker.rows["demo-chatbot"]["running"])
        result = self.run_cycle("start")
        self.assertIn("demo-mcp", result)
        self.assertTrue(self.cycle.missing)
        self.assertEqual(self.docker.events.count(("USR1", "demo-mcp")), 1)
        self.assertEqual(self.docker.events.count(("start", "demo-chatbot")), 1)

    def test_final_exit_restarts_only_fallen_service(self):
        self.run_cycle("stop")
        def fall(event):
            if event == ("start", "demo-chatbot"):
                self.docker.rows["demo-udp"].update(running=False, pid=0, status="exited", exitCode=1)
        self.docker.after = fall
        self.assertIn("OK", self.run_cycle("start"))
        self.assertEqual(self.docker.events.count(("USR1", "demo-udp")), 2)
        self.assertEqual(self.docker.events.count(("start", "demo-mcp")), 1)

    def test_exit_during_final_probes_also_gets_one_retry(self):
        self.run_cycle("stop")
        def late_exit(pid, probe, limit):
            if probe["path"] == "/health/ready" and self.docker.rows["demo-chatbot"]["running"]:
                self.docker.rows["demo-postgres"].update(running=False, pid=0, status="exited", exitCode=17)
                self.application_ready.side_effect = None
            return True
        self.application_ready.side_effect = late_exit
        self.assertIn("OK", self.run_cycle("start"))
        self.assertEqual(self.docker.events.count(("start", "demo-postgres")), 2)
        self.assertEqual(self.docker.events.count(("start", "demo-keycloak")), 1)

    def test_permanent_tcp_failure_uses_only_two_readiness_budgets(self):
        self.cfg["readySeconds"] = 2
        self.run_cycle("stop")
        self.tcp_ready.side_effect = lambda ip, port, limit: port != 2379
        result = self.run_cycle("start")
        self.assertIn("READINESS_TIMEOUT", result)
        self.assertNotIn(("start", "demo-apisix"), self.docker.events)
        self.assertTrue(self.docker.rows["demo-mcp"]["running"])
        self.assertLessEqual(self.now, 4)

    def test_final_process_substitution_is_not_silently_accepted(self):
        self.run_cycle("stop")
        def replace(event):
            if event == ("start", "demo-chatbot"):
                self.docker.rows["demo-apisix"]["pid"] += 1
        self.docker.after = replace
        with self.assertRaisesRegex(Held, "demo-apisix"):
            self.run_cycle("start")

    def test_no_retry_after_r3_drift(self):
        self.cfg["runSeconds"] = 1
        self.run_cycle("stop")
        self.run_ready.return_value = False
        def unexpected_start(event):
            if event == ("start", "demo-chatbot"):
                self.docker.rows["side-a"].update(running=True, status="running", pid=42, startedAt="alien")
        self.docker.after = unexpected_start
        with self.assertRaises(Held):
            self.run_cycle("start")
        self.assertFalse(any("Secondo e ultimo" in line for line in self.logs))

    def test_live_non_gated_probe_suffices_without_publication(self):
        self.docker.rows["demo-apisix"]["mounts"] = [["bind", "/run/example2", "/auth", False]]
        self.run_cycle("stop")
        self.run_cycle("start")
        self.run_ready.reset_mock()
        self.run_ready.return_value = False
        self.assertIn("OK", self.run_cycle("start"))
        self.run_ready.assert_not_called()
