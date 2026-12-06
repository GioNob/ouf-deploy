import contextlib
import importlib.util
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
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
BASH = shutil.which("bash")
FRAME_ARGS = ["shared-frame", "--docker-socket", SOCKET, "--onboarding-cid", OWNER,
              "--adapter-cid", ADAPTER, "--credentials", "/owner/creds", "/adapter/creds",
              "--publications", "/owner/pub", "/adapter/pub"]


def shared_frames():
    rows = {}
    for cid, role, pid, writable in ((OWNER, "owner", 17, True), (ADAPTER, "adapter", 18, False)):
        mounts = [{"Type": "bind", "RW": writable, "Source": f"/host/{name}",
                   "Destination": f"/{role}/{name}"} for name in ("creds", "pub")]
        rows[cid] = {"Id": cid, "Running": True, "User": "10006:10006", "Mounts": mounts,
                     "Pid": pid, "StartedAt": START, "RestartCount": 0,
                     "Binds": [{"Target": m["Destination"], "Source": m["Source"],
                                "NonRecursive": True} for m in mounts]}
    return rows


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

    @unittest.skipUnless(BASH, "Bash is required to exercise the runbook block")
    def test_a2_apply_block_runs_independently_of_the_plan_shell(self):
        procedure = (ROOT / "docs/PROCEDURE_RILASCIO.md").read_text(encoding="utf-8")
        apply = next(block for block in procedure.split("```bash\n")[1:]
                     if "scripts/install-ouf-a2.py apply" in block.split("```", 1)[0])
        apply = apply.split("```", 1)[0]
        digest, commit = "d" * 64, "a" * 40
        substitutions = {
            "'<clone-deploy-vps>'": '"$PWD/verified checkout"',
            "<profilo-vps>": "/private/approved profile.json",
            "<sha256-piano-approvato>": digest,
            "<commit>": commit,
            "/usr/bin/python3": "invoke_installer",
        }
        for original, replacement in substitutions.items():
            apply = apply.replace(original, replacement)
        fixture = f'''
unset profilo plan_sha checkout commit
git() {{ printf '%s\\n' '{commit}'; }}
invoke_installer() {{ printf '%s\\n' "${{PWD##*/}}" "$@"; }}
'''
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "verified checkout").mkdir()
            result = subprocess.run([BASH, "--noprofile", "--norc", "-c", fixture + apply],
                                    cwd=temp, stdin=subprocess.DEVNULL, capture_output=True,
                                    text=True, timeout=10, env={**os.environ, "BASH_ENV": ""})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            "verified checkout", "-I", "-B", "scripts/install-ouf-a2.py", "apply",
            "/private/approved profile.json", "--plan-sha256", digest,
        ])

    def test_shared_frame_selects_only_required_fields_and_checks_nonrecursive(self):
        rows = shared_frames()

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

        def mounted_directory(pid, target):
            self.assertEqual(pid, 17 if target.startswith("/owner/") else 18)
            return (8, 41) if target.endswith("pub") else (8, 42)

        with (patch.object(preflight.subprocess, "run", side_effect=docker_read) as run,
              patch.object(preflight, "mount_identity", side_effect=mounted_directory)):
            checked = (0, {"state": "CHECKED", "check": "shared-frame"})
            self.assertEqual(self.call(FRAME_ARGS), checked)
            self.assertEqual(run.call_count, 4)
            rows[ADAPTER]["Binds"][0]["NonRecursive"] = False
            status, payload = self.call(FRAME_ARGS)
            self.assertEqual((status, payload["reason"]), (2, "ADAPTER_BIND_NONRECURSIVE_UNPROVEN"))

    def test_shared_frame_requires_matching_live_directory_identities(self):
        rows = shared_frames()
        for owner, adapter, reason in (
            ((8, 41), (8, 42), "SHARED_MOUNT_IDENTITY_DRIFT"),
            ((8, 41), (9, 41), "SHARED_MOUNT_IDENTITY_DRIFT"),
            ((8, 41), FileNotFoundError(), "INPUT_UNREADABLE_OR_INVALID"),
        ):
            with (self.subTest(adapter=adapter),
                  patch.object(preflight, "inspect", side_effect=lambda _, cid, __: rows[cid]),
                  patch.object(preflight, "mount_identity", side_effect=[owner, adapter])):
                self.assertEqual(self.call(FRAME_ARGS), (2, {"state": "HELD", "reason": reason}))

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
    def test_manual_v5_runbook_uses_site_engine_setup_and_verification(self):
        runbook = (ROOT / "docs/OUF_VLINE_ACTIVATION_20261206.md").read_text(encoding="utf-8")
        blocks = [block.split("```", 1)[0] for block in runbook.split("```bash\n")[1:]]
        commands = [shlex.split(block) for block in blocks if "mountpoints-engine.sh" in block]
        self.assertEqual(commands, [
            ["sudo", "-n", "bash", "mountpoints-engine.sh", "reboot"],
            ["sudo", "-n", "bash", "mountpoints-engine.sh", "verify", "&&",
             "sudo", "-n", "python3", "-I", "-B", "check-engine.py"],
        ])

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
