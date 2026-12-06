import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


preflight = load("vline_preflight", "scripts/read-vline-preflight.py")
engine = load("g3_engine_check", "tests/vm/g3/check-engine.py")
OWNER = "a" * 64
ADAPTER = "b" * 64
SOCKET = "unix:///var/run/docker.sock"
START = "2026-12-06T15:22:05.001000001Z"


class PreflightTests(unittest.TestCase):
    def call(self, argv):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = preflight.main(argv)
        return status, json.loads(output.getvalue())

    def test_a2_missing_arguments_exit_without_a_terminal(self):
        script = ROOT / "scripts/install-ouf-a2.py"
        for args, reason in (
            (["apply", "/root/profile.json"], "APPROVED_PLAN_SHA256_REQUIRED"),
            (["bootstrap", "/root/profile.json"], "APPROVED_PLAN_SHA256_REQUIRED"),
            (["apply", ""], "ARGUMENTS_REQUIRED_OR_INVALID"),
        ):
            with self.subTest(args=args):
                result = subprocess.run([sys.executable, "-I", "-B", str(script), *args],
                                        stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(json.loads(result.stdout), {"state": "HELD", "reason": reason})

    def test_shared_frame_selects_only_required_fields_and_checks_nonrecursive(self):
        args = ["shared-frame", "--docker-socket", SOCKET, "--onboarding-cid", OWNER,
                "--adapter-cid", ADAPTER, "--credentials", "/owner/creds", "/adapter/creds",
                "--publications", "/owner/pub", "/adapter/pub"]
        rows = {}
        for cid, role, writable in ((OWNER, "owner", True), (ADAPTER, "adapter", False)):
            mounts = [{"Type": "bind", "RW": writable, "Source": f"/host/{name}",
                       "Destination": f"/{role}/{name}"} for name in ("creds", "pub")]
            rows[cid] = {"Id": cid, "Running": True, "User": "10006:10006", "Mounts": mounts,
                         "Binds": [{"Target": m["Destination"], "Source": m["Source"], "NonRecursive": True}
                                   for m in mounts]}

        def docker_read(command, **kwargs):
            self.assertEqual(command[:6], ["docker", "--host", SOCKET, "container", "inspect", "--format"])
            template = command[6]
            self.assertEqual(command[7], "--")
            self.assertNotIn(".Config.Env", template)
            self.assertNotIn("{{json .}}", template)
            self.assertIn(".Config.User", template)
            self.assertIn(".BindOptions.NonRecursive", template)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            return SimpleNamespace(returncode=0, stdout=json.dumps(rows[command[-1]]).encode())

        with patch.object(preflight.subprocess, "run", side_effect=docker_read) as run:
            self.assertEqual(self.call(args), (0, {"state": "CHECKED", "check": "shared-frame"}))
            self.assertEqual(run.call_count, 2)
            rows[ADAPTER]["Binds"][0]["NonRecursive"] = False
            self.assertEqual(self.call(args)[1]["reason"], "ADAPTER_BIND_NONRECURSIVE_UNPROVEN")

    def test_java_started_requires_new_marker_and_stable_generation(self):
        args = ["java-started", "--docker-socket", SOCKET, "--cid", OWNER,
                "--started-at", START, "--application", "OnboardingApplication"]
        generation = {"Id": OWNER, "Running": True, "Pid": 17, "RestartCount": 1, "StartedAt": START}
        marker = " INFO --- Started OnboardingApplication in 5.2 seconds\n"
        for log_time, pid, expected in (
            ("2026-12-06T15:22:05.001000002Z", 17, None),
            ("2026-12-06T15:22:05.001000000Z", 17, "JAVA_STARTED_UNPROVEN"),
            ("2026-12-06T15:22:05.001000002Z", 18, "START_GENERATION_DRIFT"),
        ):
            with self.subTest(log_time=log_time, pid=pid):
                replies = [json.dumps(generation).encode(), (log_time + marker).encode(),
                           json.dumps(dict(generation, Pid=pid)).encode()]
                with patch.object(preflight, "docker", side_effect=replies) as docker:
                    status, payload = self.call(args)
                self.assertEqual(payload.get("reason"), expected)
                self.assertEqual(status, 2 if expected else 0)
                self.assertEqual(docker.call_args_list[1].args,
                                 (SOCKET, "container", "logs", "--since", START, "--timestamps", "--", OWNER))

    def test_return_policy_uses_exact_argv_and_fails_closed(self):
        command = ["/usr/bin/python3", "-I", "-B", "/root/current checkout/scripts/install-ouf-a2.py",
                   "apply", "/root/return profile.json", "--plan-sha256", "d" * 64]
        with patch.object(preflight.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.assertEqual(self.call(["return-access", "--", *command])[0], 0)
            self.assertEqual(run.call_args.args[0], ["sudo", "-n", "-l", "--", *command])
            self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
            run.return_value.returncode = 1
            self.assertEqual(self.call(["return-access", "--", *command])[1]["reason"],
                             "RETURN_COMMAND_NOT_AUTHORIZED")
            run.reset_mock()
            self.assertEqual(self.call(["return-access"])[1]["reason"], "EXACT_RETURN_COMMAND_REQUIRED")
            run.assert_not_called()


class EngineTests(unittest.TestCase):
    def test_versions_and_running_socket_owners(self):
        for version, owner, expected in (("2.3.5", 44, None),
                                         ("2.3.4", 44, "G3_ENGINE_VERSION_DRIFT"),
                                         ("2.3.5", 45, "G3_ENGINE_SOCKET_OWNER")):
            with self.subTest(version=version, owner=owner):
                def read(*args):
                    if args[0] == "ss":
                        return ("u_str LISTEN 0 4096 /var/run/docker.sock 100 * 0 "
                                'users:(("dockerd",pid=43,fd=8))\n'
                                f"u_str LISTEN 0 4096 /run/containerd/containerd.sock 200 * 0 "
                                f'users:(("containerd",pid={owner},fd=9))')
                    if args[0] == "docker":
                        self.assertEqual(args[1:3], ("--host", SOCKET))
                        return "29.8.1"
                    self.assertEqual(args, (str(engine.PROC / "44/exe"), "--version"))
                    return f"containerd github.com/containerd/containerd v{version} commit"

                with (patch.object(engine, "command", side_effect=read),
                      patch.object(engine, "uses_socket", return_value=True) as binding,
                      patch.object(engine, "main_pid", side_effect=[43, 44, 43, 44]),
                      patch.object(Path, "read_text", return_value="boot-id\n")):
                    if expected:
                        with self.assertRaisesRegex(engine.Held, expected):
                            engine.observe()
                    else:
                        result = engine.observe()
                        self.assertEqual((result["bootId"], result["docker"], result["containerd"]),
                                         ("boot-id", "29.8.1", "2.3.5"))
                    binding.assert_any_call(43, "--containerd", engine.CONTAINERD_SOCKET)


if __name__ == "__main__":
    unittest.main()
