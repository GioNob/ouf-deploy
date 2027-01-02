"""Opt-in automatic restart and memory limits: grammar, frame, approval, process states and the real shell."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import test_module_release as fixture
from tools.module_release import docker, frame, operation, resilience, return_operation, supervised_gate as gate
from tools.module_release.contract import ENTRY, Held, validate
from tools.module_release.frame_spec import create_request
from tools.module_release.public_output import private_config
from tools.platform_restart import docker as restart_docker, profile as restart_profile

LIMIT = 1536 << 20
ON = {"restart": True, "memory": {"limitBytes": LIMIT, "maxRamPercentage": 60}}
OFF = {"restart": False, "memory": None}
JAVA = f"JAVA_TOOL_OPTIONS=-XX:MaxRAM={LIMIT} -XX:MaxRAMPercentage=60 -XX:+ExitOnOutOfMemoryError"


class Case(unittest.TestCase):
    def setUp(self):
        case = fixture.ReleaseTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.case, self.p, self.rt, self.root = case, case.p, case.rt, case.root
        self.p["migration"] = {"mode": "none", "rollbackCompatible": True}
        self.p["resilience"] = copy.deepcopy(ON)

    def held(self, code):
        result = operation.plan(self.p, self.rt)
        self.assertEqual((result["status"], result.get("reason")), ("HELD", code), result)

    def env(self, cid=fixture.NEW):
        return self.rt.docs[cid]["Config"]["Env"]


class Release(Case):
    def test_without_the_section_the_create_request_is_unchanged(self):
        del self.p["resilience"]
        old = self.rt.docs[fixture.OLD]
        self.assertIs(resilience.project(self.p, old), old)
        self.assertEqual(self.case.execute()["status"], "READY")
        new = self.rt.docs[fixture.NEW]
        self.assertEqual(new["Config"]["Entrypoint"], ENTRY)
        self.assertEqual(new["Config"]["Env"], ["KEEP=fixture"])
        self.assertNotIn("Memory", new["HostConfig"])

    def test_release_installs_gate_limits_and_java_options(self):
        planned = operation.plan(self.p, self.rt)
        self.assertEqual(planned["plan"]["resilience"], ON)
        self.assertEqual(planned["plan"]["approvalLines"], [
            "Ripartenza automatica dopo un errore: attiva, attesa da 1 a 60 secondi, "
            "di nuovo minima dopo 300 secondi di lavoro",
            f"Memoria del servizio: al massimo {LIMIT} byte, memoria Java al 60%"])
        self.assertEqual(self.case.execute()["status"], "READY")
        new = self.rt.docs[fixture.NEW]
        self.assertEqual(new["Config"]["Entrypoint"], gate.ENTRY)
        self.assertEqual((new["HostConfig"]["Memory"], new["HostConfig"]["MemorySwap"]), (LIMIT, LIMIT))
        # Docker keeps its own hands off: a daemon restart must not start what the governed restart owns.
        self.assertEqual(new["HostConfig"]["RestartPolicy"], {"Name": "no"})
        self.assertEqual(self.env(), ["KEEP=fixture", "OUF_GATE_DELAY_SECONDS=1", "OUF_GATE_MAX_DELAY_SECONDS=60",
                                      "OUF_GATE_STABLE_SECONDS=300", JAVA])
        old = self.rt.docs[fixture.OLD]
        self.assertEqual((old["Config"]["Entrypoint"], old["Config"]["Env"]), (ENTRY, ["KEEP=fixture"]))

    def test_failed_candidate_restores_the_predecessor_as_it_was(self):
        before = copy.deepcopy(self.rt.docs[fixture.OLD])
        self.rt.fault = "readiness"
        result = self.case.execute()
        self.assertEqual((result["status"], result["rollback"]), ("HELD", "ROLLED_BACK"))
        after = self.rt.docs[fixture.OLD]
        self.assertEqual((after["Config"], after["HostConfig"]), (before["Config"], before["HostConfig"]))

    def test_changed_limit_in_the_created_container_is_refused(self):
        create = self.rt.create
        def without_limit(name, request):
            cid = create(name, request)
            self.rt.docs[cid]["HostConfig"]["Memory"] = 0
            return cid
        with patch.object(self.rt, "create", without_limit):
            result = self.case.execute()
        self.assertEqual((result["status"], result["reason"]), ("HELD", "CONFIGURATION_DELTA"))

    def follow(self, spec, *, same_image=True):
        """Release again from the container the previous release left."""
        doc = self.rt.docs[fixture.NEW]
        doc = {**doc, "Id": fixture.OLD, "Name": "/" + self.p["container"], "RestartCount": 0}
        for network in doc["NetworkSettings"]["Networks"].values():
            network["Aliases"] = [a for a in network["Aliases"] if a != fixture.NEW[:12]] + [fixture.OLD[:12]]
        self.rt.docs = {fixture.OLD: doc}
        self.rt.gates.clear()
        self.p["oldImage"] = doc["Image"]
        if spec is None:
            self.p.pop("resilience", None)
        else:
            self.p["resilience"] = spec

    def test_same_image_only_when_something_changes_and_way_back(self):
        self.assertEqual(self.case.execute()["status"], "READY")
        self.follow(copy.deepcopy(ON))
        self.held("ALREADY_INSTALLED")
        self.p["resilience"] = dict(ON, stableSeconds=30)
        self.assertEqual(operation.plan(self.p, self.rt)["status"], "PLANNED")
        self.p["resilience"] = dict(OFF)
        self.assertEqual(operation.plan(self.p, self.rt)["plan"]["approvalLines"], [
            "Ripartenza automatica dopo un errore: spenta", "Memoria del servizio: nessun limite"])
        self.assertEqual(self.case.execute()["status"], "READY")
        new = self.rt.docs[fixture.NEW]
        self.assertEqual((new["Config"]["Entrypoint"], new["Config"]["Env"], new["HostConfig"]["Memory"]),
                         (ENTRY, ["KEEP=fixture"], 0))

    def test_profile_without_section_keeps_what_is_installed(self):
        self.assertEqual(self.case.execute()["status"], "READY")
        self.follow(None)
        self.held("ALREADY_INSTALLED")
        frame.baseline(self.p, self.rt.inspect(self.p["container"]))

    def test_return_to_the_predecessor_after_ready(self):
        # The successor may have restarted its application: CID, StartedAt and RestartCount do not move.
        stamp = self.case.planned()
        self.assertEqual(operation.apply(self.p, stamp, self.rt)["status"], "READY")
        result = operation.reviewed.return_run(self.p, stamp, self.rt)
        self.assertEqual(result["status"], "ROLLED_BACK", result)

    def test_image_options_stay_and_conflicts_are_refused(self):
        with patch.object(self.rt, "image_defaults", return_value={"Env": ["JDK_JAVA_OPTIONS=-XX:+ExitOnOutOfMemoryError"]}):
            fixture.artifact(self.p, self.root, image_env=["JDK_JAVA_OPTIONS=-XX:+ExitOnOutOfMemoryError"])
            self.rt.blob = None
            self.assertEqual(operation.plan(self.p, self.rt)["status"], "PLANNED")
        fixture.artifact(self.p, self.root, image_env=["JAVA_TOOL_OPTIONS=-Dimage=1"])
        self.held("IMAGE_RESERVED_ENV")
        fixture.artifact(self.p, self.root)
        env = self.rt.docs[fixture.OLD]["Config"]["Env"]
        for name, value in (("JDK_JAVA_OPTIONS", "-Xmx2g"), ("JDK_JAVA_OPTIONS", "-XX:MaxRAMPercentage=75"),
                            ("JDK_JAVA_OPTIONS", "-XX:-ExitOnOutOfMemoryError"), ("JDK_JAVA_OPTIONS", "@/app/options"),
                            ("_JAVA_OPTIONS", "-XX:MaxHeapSize=1g"), ("JAVA_TOOL_OPTIONS", "-Downer=other")):
            with self.subTest(name=name, value=value):
                env[:] = ["KEEP=fixture", name + "=" + value]
                self.held("JAVA_OPTIONS_CONFLICT")
        env[:] = ["KEEP=fixture", "JDK_JAVA_OPTIONS=-XX:MaxRAMPercentage=60.0 -XX:+ExitOnOutOfMemoryError"]
        self.assertEqual(operation.plan(self.p, self.rt)["status"], "PLANNED")

    def test_command_percentage_must_agree(self):
        command = ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/application.jar"]
        self.p["gate"]["command"] = command
        doc = self.rt.docs[fixture.OLD]
        doc["Config"]["Cmd"], doc["Args"] = command, ENTRY[1:] + command
        self.held("JAVA_OPTIONS_CONFLICT")
        self.p["resilience"]["memory"]["maxRamPercentage"] = 75
        self.assertEqual(operation.plan(self.p, self.rt)["status"], "PLANNED")

    def test_stop_signal_must_reach_the_shell(self):
        self.rt.docs[fixture.OLD]["Config"]["StopSignal"] = "SIGQUIT"
        self.held("SUPERVISED_STOP_SIGNAL")

    def test_delta_cannot_touch_the_reserved_names(self):
        self.p.update(envAllowlist=["JAVA_TOOL_OPTIONS"],
                      configDelta={"env": [dict(name="JAVA_TOOL_OPTIONS", before=None, after="-Dx=1")]})
        self.held("AMBIGUOUS_ENV")

    def test_with_a_delta_both_reviews_are_shown(self):
        self.p.update(envAllowlist=["FEATURE"], configDelta={"env": [dict(name="FEATURE", before=None, after="on")]})
        body = operation.plan(self.p, self.rt)["plan"]
        self.assertEqual(len(body["approvalLines"]), 3)
        self.assertEqual(self.case.execute()["status"], "READY")
        self.assertIn("FEATURE=on", self.env())
        self.assertIn(JAVA, self.env())

    def test_first_install_uses_the_same_frame(self):
        from test_module_install import setup_profile
        with tempfile.TemporaryDirectory() as directory:
            p = setup_profile(directory)
        java = Path(p["gate"]["command"][0]).name == "java"
        p["resilience"] = ON if java else {"restart": True, "memory": {"limitBytes": LIMIT}}
        facts = {"imageId": "sha256:" + "b" * 64, "Config": {}, "networks": {
            name: {"NetworkID": "3" * 64, "ips": [], "aliases": []} for name in p["networks"]}}
        request = create_request(p, facts, "a" * 64)
        self.assertEqual((request["Entrypoint"], request["HostConfig"]["Memory"], request["HostConfig"]["RestartPolicy"]),
                         (gate.ENTRY, LIMIT, {"Name": "no"}))
        self.assertEqual(JAVA in request["Env"], java)


class Grammar(Case):
    def test_closed_section(self):
        validate(self.p)
        for wrong in ({}, None, {"restart": True}, {"memory": None}, dict(ON, restart=1), dict(ON, extra=1),
                      dict(ON, delaySeconds=0), dict(ON, delaySeconds=61), dict(ON, stableSeconds="5"),
                      dict(OFF, delaySeconds=2), dict(ON, memory={"limitBytes": LIMIT}),
                      dict(ON, memory={"limitBytes": True, "maxRamPercentage": 60}),
                      dict(ON, memory={"limitBytes": 1 << 20, "maxRamPercentage": 60}),
                      dict(ON, memory={"limitBytes": LIMIT, "maxRamPercentage": 100})):
            with self.subTest(wrong=wrong):
                self.p["resilience"] = wrong
                with self.assertRaisesRegex(Held, "^INVALID_RESILIENCE$"):
                    validate(self.p)

    def test_other_runtimes_have_a_limit_without_java_options(self):
        self.p["gate"]["command"] = ["/usr/local/bin/ouf-mcp", "server"]
        self.p["resilience"]["memory"].pop("maxRamPercentage")
        validate(self.p)
        config, host = {"Cmd": self.p["gate"]["command"], "Env": ["JAVA_TOOL_OPTIONS=-Dkept=1"]}, {}
        resilience.launch(self.p, config, host)
        self.assertEqual(config["Env"][0], "JAVA_TOOL_OPTIONS=-Dkept=1")
        self.assertFalse(any("MaxRAM" in entry for entry in config["Env"]))

    def test_gate_and_options_are_public_configuration(self):
        # A frame taken for a secret would change every public digest of the plan.
        self.assertFalse(private_config({"Entrypoint": gate.ENTRY, "Cmd": ["java"], "Env": [JAVA]}))

    def test_summary_accepts_only_the_closed_lines(self):
        spec = importlib.util.spec_from_file_location("review_lines", fixture.ROOT / ".github/scripts/release_review.py")
        review = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(review)
        for section in (ON, OFF, {"restart": True, "memory": {"limitBytes": LIMIT}}):
            shown = resilience.lines({"resilience": section})
            self.assertEqual(review.delta_lines({"approvalLines": shown}), shown)
        with self.assertRaises(SystemExit):
            review.delta_lines({"approvalLines": ["Memoria del servizio: nessun limite\naltro"]})


class States(unittest.TestCase):
    """The host reads the state from procfs: PID 1's signals and its children."""
    command = ["java", "-jar", "/app/app.jar"]

    def setUp(self):
        self.proc = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pid1, self.child = self.proc / "42", self.proc / "57"
        (self.pid1 / "task/42").mkdir(parents=True)
        self.child.mkdir()
        (self.pid1 / "cmdline").write_bytes(gate.command_line(gate.ENTRY + self.command))
        self.observe(0, [])

    def observe(self, caught, children, argv=None):
        (self.pid1 / "status").write_text(f"NSpid:\t42\t1\nSigCgt:\t{caught:016x}\n")
        (self.pid1 / "task/42/children").write_text(" ".join(children))
        (self.child / "cmdline").write_bytes(gate.command_line(argv or self.command))

    def test_release_and_governed_restart_read_the_same_states(self):
        rt = docker.Docker({"gate": {"command": self.command}})
        doc = {"State": {"Pid": 42, "Running": True}, "Config": {"Entrypoint": gate.ENTRY}}
        profile = {"entrypoint": ["/example/sh", *gate.ENTRY[1:]], "command": self.command}
        rows = (("arming", 0, [], None, False, False), ("armed", gate.USR1 | gate.TERM, ["99"], None, True, False),
                ("restarting", gate.TERM, [], None, False, False), ("restarting", gate.TERM, ["99"], None, False, False),
                ("restarting", gate.TERM, ["57"], ["sleep", "4"], False, False),
                ("application", gate.TERM, ["57"], None, False, True))
        def host(*parts):
            return self.proc / parts[1] if parts[0] == "/proc" and len(parts) > 1 else Path(*parts)
        for expected, caught, children, argv, waiting, running in rows:
            with self.subTest(expected=expected, children=children), \
                    patch.object(docker, "Path", side_effect=host), \
                    patch.object(docker.signal, "SIGUSR1", 10, create=True), \
                    patch.object(docker, "gate_shell_matches", return_value=True), \
                    patch.object(docker.os, "readlink", return_value="/opt/java/bin/java"), \
                    patch.object(Path, "readlink", return_value=Path("/opt/java/bin/java")):
                self.observe(caught, children, argv)
                (self.pid1 / "cmdline").write_bytes(gate.command_line(gate.ENTRY + self.command))
                self.assertEqual((rt.process(doc, gated=True), rt.process(doc, gated=False)), (waiting, running))
                (self.pid1 / "cmdline").write_bytes(gate.command_line(profile["entrypoint"] + self.command))
                self.assertEqual(gate.pid1_state(self.pid1, profile), expected)

    def test_another_program_is_not_the_gate(self):
        (self.pid1 / "cmdline").write_bytes(gate.command_line(["/bin/sh", "-c", "other"]))
        self.assertIsNone(gate.shell_state(self.pid1, gate.ENTRY, self.command))

    def test_governed_restart_profile_and_schema_know_the_gate(self):
        schema = (fixture.ROOT / "contracts/platform-restart-profile-v1.schema.json").read_text(encoding="utf-8")
        self.assertIn(json.dumps(gate.GATE), schema)
        probe = {"type": "actuator", "address": "127.0.0.1", "port": 8080, "path": "/ready", "acceptStatus": [200],
                 "timeoutSeconds": 1, "budgetSeconds": 2}
        section = {"imageId": "sha256:" + "a" * 64, "entrypoint": gate.ENTRY, "command": self.command}
        restart_profile.validate_gate(section, probe, 5)
        with self.assertRaisesRegex(restart_profile.Held, "INVALID_GATE_ENTRYPOINT"):
            restart_profile.validate_gate(dict(section, entrypoint=["/bin/sh", "-c", gate.GATE + " ", "ouf-gated-application"]),
                                          probe, 5)

    def test_governed_restart_dispatches_on_the_gate(self):
        self.observe(gate.TERM, [])
        with patch.object(restart_docker, "Path", side_effect=lambda *a: self.proc if a == ("/proc",) else Path(*a)), \
                patch.object(restart_docker.signal, "SIGUSR1", 10, create=True):
            self.assertEqual(restart_docker.pid1_state(42, {"entrypoint": gate.ENTRY, "command": self.command}), "restarting")


@unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "POSIX shell required")
class Shell(unittest.TestCase):
    """The program itself, without Docker."""
    def start(self, script, **settings):
        env = {**os.environ, **{gate.SETTINGS[k][0]: str(v) for k, v in settings.items()}}
        process = subprocess.Popen([*gate.ENTRY, "sh", "-c", script], env=env, text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(process.stderr.close)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.kill)
        time.sleep(.5)
        return process

    def test_waits_for_admission_and_stops_at_once(self):
        process = self.start("echo ran")
        self.assertIsNone(process.poll())
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(5), 143)
        self.assertEqual(process.stdout.read(), "")

    def test_failures_restart_with_growing_capped_delays_until_success(self):
        with tempfile.TemporaryDirectory() as directory:
            process = self.start(f'echo x >> {directory}/n; [ "$(wc -l < {directory}/n)" -ge 4 ] || exit 3', maxDelaySeconds=2)
            process.send_signal(signal.SIGUSR1)
            self.assertEqual(process.wait(20), 0)
            delays = [line.rsplit(" ", 1)[1] for line in process.stderr.read().splitlines() if line.startswith("ouf-gate")]
        self.assertEqual(delays, ["1s", "2s", "2s"])

    def test_stable_run_resets_the_delay(self):
        process = self.start("sleep 1; exit 1", stableSeconds=1)
        process.send_signal(signal.SIGUSR1)
        time.sleep(5)
        process.send_signal(signal.SIGTERM)
        process.wait(5)
        lines = [line for line in process.stderr.read().splitlines() if line.startswith("ouf-gate")]
        self.assertGreaterEqual(len(lines), 2)
        self.assertEqual({line.rsplit(" ", 1)[1] for line in lines}, {"1s"})

    def test_stop_reaches_the_application_and_keeps_its_exit_code(self):
        process = self.start('trap "echo closed; exit 7" TERM; while :; do sleep 0.1; done')
        process.send_signal(signal.SIGUSR1)
        time.sleep(1.5)
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(5), 7)
        self.assertEqual(process.stdout.read(), "closed\n")

    def test_stop_right_after_admission_is_never_lost(self):
        # Between fork and exec the child still has the handlers of the shell, which swallow the signal.
        waiting = [subprocess.Popen([*gate.ENTRY, "sleep", "60"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    start_new_session=True) for _ in range(120)]
        time.sleep(2)
        try:
            for number, process in enumerate(waiting):
                process.send_signal(signal.SIGUSR1)
                time.sleep(number % 24 * .0001)
                process.send_signal(signal.SIGTERM)
            time.sleep(5)
            self.assertEqual([number % 24 for number, process in enumerate(waiting) if process.poll() is None], [])
        finally:
            for process in waiting:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)

    def test_stop_during_a_delay(self):
        process = self.start("exit 1", delaySeconds=30)
        process.send_signal(signal.SIGUSR1)
        time.sleep(1.5)
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(5), 143)


if __name__ == "__main__":
    unittest.main()
