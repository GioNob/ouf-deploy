"""C7 offline. Execute the hosted selector without credentials or network."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml

from site_profile_fixture import approved, c4_bytes, facts_by_host, sha, v1, v2, v3
import test_installer_seed as seed_test
from tools.site_profile import Invalid
from tools.site_profile.generate import build
from tools.site_profile.runner import INSTALL_LABEL, binding, routes
from tools.module_release.contract import matches


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/module-install.yml").read_bytes())
JOBS = WORKFLOW["jobs"]
SCRIPT = ROOT / "scripts/bootstrap-runner.sh"
MARKER = "SYNTHETIC_PRIVATE_INPUT"


def label_cases():
    admin = yaml.safe_load((ROOT / ".github/workflows/vertical-mock-admin.yml").read_bytes())["jobs"]
    target = admin["apply"]["runs-on"][-1]
    return (("label-core", True), ("label-" + "a" * 95, True), ("label-" + "a" * 96, False),
            (target, False), (target.upper(), False), ("other-target", False), ("label-", False),
            ("label-!", False), ("label-a,b", False), ("LABEL-CORE", False))


def script(step):
    return step["run"].split("<<'PY'\n")[1].rsplit("\nPY", 1)[0]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class Routing(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def batch(self, profile):
        def write(name, value):
            path = self.root / name
            path.write_bytes(c4_bytes(value))
            return path
        manifest = approved(profile)
        facts = [(write(k, item), sha(item)) for k, item in facts_by_host(profile).items()]
        return build(write("profile", profile), write("manifest", manifest), facts)

    def project(self, profile):
        batch = self.batch(profile)
        return routes(batch, batch["preliminarySha256"])

    def select(self, raw, instance="mcp", **changes):
        path = self.root / "output"
        path.write_bytes(b"")
        env = dict(INSTANCE=instance, RESUME_PLAN="", RETURN_PLAN="", ROUTES=raw.decode(),
                   ROUTES_SHA256=digest(raw), GITHUB_REPOSITORY="fixture/deploy",
                   GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="b" * 40,
                   GITHUB_OUTPUT=str(path), GITHUB_STEP_SUMMARY=str(self.root / "summary"))
        env.update(changes)
        with patch.dict(os.environ, env, clear=True), redirect_stdout(io.StringIO()) as log:
            exec(script(JOBS["intent"]["steps"][0]), {})
        output = dict(line.split("=", 1) for line in path.read_text().splitlines())
        self.assertEqual(set(output), {"label", "binding", "digest", "module"})
        for value in ("runnerSha256", "runner-core", "runner-edge", MARKER):
            self.assertNotIn(value, log.getvalue() + path.read_text())
        return output

    def test_structure(self):
        dispatch = WORKFLOW[True]["workflow_dispatch"]["inputs"]
        self.assertEqual(dispatch.keys(), {"module", "resume_plan", "return_plan", "window_run"})
        self.assertEqual(WORKFLOW["permissions"], {})
        self.assertEqual(WORKFLOW["concurrency"], {"group": "ouf-vps-privileged-operations",
                                                  "cancel-in-progress": False})
        self.assertEqual(JOBS["intent"]["runs-on"], "ubuntu-24.04")
        self.assertEqual(JOBS["apply"]["needs"], ["intent", "plan", "review_apply"])
        self.assertEqual(JOBS["plan"]["if"], "inputs.return_plan == ''")
        self.assertEqual(JOBS["rollback"]["if"], "inputs.return_plan != ''")
        for phase in ("plan", "apply", "rollback"):
            job = JOBS[phase]
            self.assertNotIn("environment", job)
            if phase == "plan":
                self.assertEqual(job["needs"], "intent")
            else:
                review = JOBS["review_" + phase]
                self.assertIn("review_" + phase, job["needs"])
                self.assertEqual(review["environment"], "ouf-vps-privileged")
                self.assertEqual(review["name"], "review " + job["name"])
                self.assertEqual(review["permissions"], {})
            self.assertEqual(job["permissions"], {"contents": "read", "actions": "read", "deployments": "read"})
            self.assertEqual(job["runs-on"], ["self-hosted", "Linux", "X64", "${{ needs.intent.outputs.label }}"])
            self.assertNotIn("ROUTES", str(job))
            self.assertNotIn("fromJSON", str(job))
            self.assertTrue(job["name"].endswith("${{ needs.intent.outputs.binding }}"))
            self.assertIs(job["steps"][1]["with"]["persist-credentials"], False)
            self.assertEqual(job["steps"][2]["env"]["MODULE"], "${{ needs.intent.outputs.module }}")

    def test_c7_routing_and_read_only_iam(self):
        first = self.project(v1())
        self.assertEqual(first, self.project(v1()))
        for profile in v3():
            raw = self.project(profile)
            for key, spec in profile["modules"].items():
                host = profile["hosts"][spec["hostId"]]
                self.assertEqual(binding(host)["directory"], host["paths"]["runner"])
                result = self.select(raw, key)
                self.assertEqual(result["label"], host["runnerLabel"])
                if key != "mcp":
                    self.assertEqual(result, self.select(first, key))
                self.assertEqual(result["module"], spec["module"])
            self.assertNotIn(profile["iam"]["issuer"].encode(), raw)
            self.assertNotIn(b"runnerAccount", raw)

    def test_resume_and_return_use_same_runner_and_digest_protocol(self):
        raw = self.project(v2())
        stamp = "d" * 64
        for changes in ({}, {"WINDOW_RUN": "122"}, {"RESUME_PLAN": stamp}, {"RETURN_PLAN": stamp}):
            output = self.select(raw, **changes)
            self.assertEqual(output["label"], "label-edge")
            scope = dict(run="123", attempt="1", commit="b" * 40, operation="module-install",
                         schema="ouf.module-install.v1", module="mcp")
            if "WINDOW_RUN" in changes:
                scope["windowRun"] = changes["WINDOW_RUN"]
            if "RESUME_PLAN" in changes:
                scope["resumePlan"] = stamp
            self.assertEqual(output["digest"], changes.get("RETURN_PLAN", sha(scope)))
            self.assertEqual(output["binding"], sha([digest(b"runner-edge"), "123", "1", "b" * 40, "mcp"]))
            for phase in ("plan", "apply", "rollback"):
                env = dict(MODULE="mcp", RUNNER_NAME="runner-edge", GITHUB_RUN_ID="123",
                           GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="b" * 40, SELECTED=output["binding"])
                check = script(JOBS[phase]["steps"][0])
                with patch.dict(os.environ, env, clear=True):
                    exec(check, {})
                    # A failed-job rerun keeps the binding: only the executor may refuse it.
                    with patch.dict(os.environ, GITHUB_RUN_ATTEMPT="2"):
                        exec(check, {})
                    for drift in (dict(RUNNER_NAME="runner-core"), dict(GITHUB_RUN_ID="124"),
                                  dict(GITHUB_SHA="c" * 40)):
                        with patch.dict(os.environ, drift), self.assertRaisesRegex(SystemExit, "RUNNER_MISMATCH"):
                            exec(check, {})

    def test_untrusted_or_ambiguous_routes_never_publish(self):
        batch = self.batch(v2())
        pin = batch["preliminarySha256"]
        raw = routes(batch, pin)
        with self.assertRaises(Invalid):
            routes(batch, "0" * 64)
        batch["hosts"]["edge"]["policy"]["host"]["runnerLabel"] = "elsewhere"
        with self.assertRaises(Invalid):
            routes(batch, pin)
        def reject(value, **changes):
            with self.assertRaisesRegex(SystemExit, "INVALID_") as error:
                self.select(value, **changes)
            self.assertNotIn(MARKER, str(error.exception))
            self.assertEqual((self.root / "output").read_bytes(), b"")
        for change in (dict(instance="missing"), dict(instance="a\nlabel=other"), dict(ROUTES_SHA256="0" * 64),
                       dict(GITHUB_REPOSITORY="other/repo"), dict(GITHUB_SHA="f" * 40),
                       dict(WINDOW_RUN="../0"), dict(WINDOW_RUN="122", RETURN_PLAN="a" * 64),
                       dict(RESUME_PLAN="x"), dict(RETURN_PLAN="a" * 64, RESUME_PLAN="b" * 64)):
            reject(raw, **change)
        reject(raw.replace(b'"label":', b'"label":"duplicate","label":'))
        for label in (["self-hosted"], "${{ inputs.module }}", "x\nlabel=" + MARKER, "a,b",
                      "self-hosted", "Linux", "label-core", "LABEL-CORE", ""):
            data = json.loads(raw)
            data["hosts"][1]["label"] = label
            reject(c4_bytes(data))
        data = json.loads(raw)
        data["hosts"][1]["instances"]["gateway"] = "gateway"
        reject(c4_bytes(data))

    def test_distinct_instance_and_native_name(self):
        data = json.loads(self.project(v2()))
        items = data["hosts"][1]["instances"]
        items["proxy-2"] = items.pop("mcp")
        self.assertEqual(self.select(c4_bytes(data), "proxy-2")["module"], "mcp")
        items["proxy-3"] = "mcp"
        with self.assertRaises(SystemExit):
            self.select(c4_bytes(data), "proxy-2")

    def test_reserved_install_labels_in_projection_and_intent(self):
        routes_doc = json.loads(self.project(v1()))
        for i, (label, accepted) in enumerate(label_cases()):
            profile = v1()
            profile["hosts"]["core"]["runnerLabel"] = label
            if accepted:
                self.assertEqual(self.select(self.project(profile))["label"], label)
                continue
            with self.subTest(case=i, stage="projection"), self.assertRaises(Invalid):
                self.project(profile)
            routes_doc["hosts"][0]["label"] = label
            with self.subTest(case=i, stage="intent"):
                with self.assertRaisesRegex(SystemExit, "INVALID_RUNNER_BINDING"):
                    self.select(c4_bytes(routes_doc))
                self.assertEqual((self.root / "output").read_bytes(), b"")

    def test_other_self_hosted_jobs_require_a_distinct_label(self):
        from test_installer_release_path import check, roots
        defaults = {"self-hosted", "linux", "x64"}
        folder = ROOT / ".github/workflows"
        release = check(folder, roots())
        for path in folder.glob("*.y*ml"):
            raw = path.read_bytes()
            if path.name in release or b"self-hosted" not in raw:
                continue
            for name, job in yaml.safe_load(raw)["jobs"].items():
                target = job.get("runs-on", [])
                if isinstance(target, list) and "self-hosted" in target:
                    with self.subTest(workflow=path.name, job=name):
                        extra = {label.lower() for label in target} - defaults
                        self.assertTrue(any("$" not in label and not matches(INSTALL_LABEL, label) for label in extra))


class Bootstrap(unittest.TestCase):
    def test_registration_label_guard(self):
        # Execute only the name and label guards, without host probes or registration.
        text = SCRIPT.read_text()
        guards = text[text.index("LC_ALL=C"):text.index("[[ $repository =~")]
        code = 'fail() { exit 1; }\nname=runner-core\nlabel=$1\n' + guards
        for i, (label, accepted) in enumerate(label_cases()):
            with self.subTest(case=i):
                result = subprocess.run([shutil.which("bash"), "-c", code, "test", label],
                                        stdin=subprocess.DEVNULL, capture_output=True)
                self.assertEqual(result.returncode, 0 if accepted else 1)

    def test_seed_rejects_ambiguous_or_executable_parameters(self):
        host = v1()["hosts"]["core"]
        for key, value in (("runnerLabel", "X64"), ("runnerLabel", "label,other"),
                           ("runnerAccount", "root"), ("runnerName", "name\nother"),
                           ("runnerUnit", "../other.service"), ("runnerRepository", "org/../repo")):
            with self.subTest(field=key), self.assertRaises(Invalid):
                binding(dict(host, **{key: value}))

    def test_seed_handoff_requires_verified_host(self):
        guest = seed_test.guest
        case = seed_test.Guest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        cfg = case.initial
        home = case.root / "runner"
        home.mkdir()
        cfg["paths"]["runner"] = str(home)
        cfg["paths"]["rootClone"] = str(ROOT)
        case.plan["configSha256"] = sha(cfg)
        case.plan["planSha256"] = sha({k: v for k, v in case.plan.items() if k != "planSha256"})
        (case.root / "seed.json").write_bytes(c4_bytes(case.cfg))
        guest.execute("boot")
        user = SimpleNamespace(pw_uid=42, pw_dir=str(home), pw_shell="/usr/sbin/nologin")
        self.enterContext(patch.dict(sys.modules, pwd=SimpleNamespace(getpwnam=lambda _: user)))
        uname = self.enterContext(patch.object(os, "uname", create=True, return_value=SimpleNamespace(
            nodename=cfg["dnsName"])))
        start = self.enterContext(patch.object(subprocess, "run"))
        archive = case.root / "archive"
        archive.touch()
        with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
            guest.start_runner(archive)
        start.assert_not_called()
        guest.execute("apply", case.proof())
        case.run.return_value = SCRIPT.read_bytes()
        uname.return_value.nodename = "other"
        with self.assertRaisesRegex(guest.Held, "SEED_HOST"):
            guest.start_runner(archive)
        start.assert_not_called()
        uname.return_value.nodename = cfg["dnsName"]
        verified = guest.read("verified.json")
        for raw in (b"{", c4_bytes(dict(verified, reviewRef="other")), c4_bytes(dict(verified, extra=True))):
            (case.root / "verified.json").write_bytes(raw)
            with self.subTest(length=len(raw)), self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
                guest.start_runner(archive)
        start.assert_not_called()
        (case.root / "verified.json").write_bytes(c4_bytes(verified))
        with patch.object(guest, "run", side_effect=subprocess.CalledProcessError(1, "ssh-keygen")) as verify:
            with self.assertRaisesRegex(guest.Held, "SEED_UNCERTAIN"):
                guest.start_runner(archive)
            self.assertEqual(verify.call_args.args[:3], ("ssh-keygen", "-Y", "verify"))
        payload = case.root / "install-docker.sh"
        original = payload.read_bytes()
        payload.write_bytes(b"changed")
        with self.assertRaisesRegex(guest.Held, "SEED_SCRIPT"):
            guest.start_runner(archive)
        payload.write_bytes(original)
        start.assert_not_called()
        # Simulate the POSIX ownership and path of only the service home.
        real = guest.Path
        service = Mock()
        service.__str__ = Mock(return_value="/fixture/runner")
        user.pw_dir = str(service)
        service.lstat.return_value = SimpleNamespace(st_mode=0o40700, st_uid=user.pw_uid)
        service.iterdir.return_value = []
        with (patch.object(guest, "Path", side_effect=lambda p: service if p == str(home) else real(p)),
              patch.object(guest.time, "time", return_value=case.cfg["validUntil"] + 1)):
            guest.start_runner(archive)
        self.assertEqual(case.native.call_count, 2)  # Only the original seed plan and apply.
        start.assert_called_once()
        command, = start.call_args.args
        self.assertIn("--uid=" + cfg["runnerAccount"], command)
        self.assertIn("--unit=" + cfg["runnerUnit"], command)
        self.assertIn("--property=TemporaryFileSystem=/fixture/runner:rw,noswap,mode=0700,uid=42", command)
        self.assertEqual(command[-7:-2], [cfg[k] for k in ("runnerAccount", "runnerRepository",
                                                          "runnerUnit", "runnerName", "runnerLabel")])
        self.assertIs(start.call_args.kwargs["stdin"], sys.stdin.buffer)
        self.assertNotIn(MARKER, str(start.call_args))

    def test_shell_and_registration_arguments(self):
        subprocess.run([shutil.which("bash"), "-n", SCRIPT.relative_to(ROOT).as_posix()], cwd=ROOT, check=True)
        text = SCRIPT.read_text()
        for forbidden in ("sudo ", "--token", "REGISTRATION_TOKEN", "--replace"):
            self.assertNotIn(forbidden, text)
        self.assertIn("! -w /run/docker.sock", text)
        self.assertIn("3<&0 <<'PY'", text)
        with patch.object(os, "execv", side_effect=SystemExit(0)) as launch, self.assertRaises(SystemExit):
            self.register(child=0)
        self.assertEqual(launch.call_args.args[1], ["./config.sh", "--ephemeral", "--disableupdate",
                         "--url", "https://github.com/fixture/deploy", "--name", "runner-core",
                         "--labels", "label-core", "--work", "_work"])
        self.assertNotIn(MARKER, str(launch.call_args))

    def register(self, child=42, status=0, **changes):
        config = dict(agentName="runner-core", gitHubUrl="https://github.com/fixture/deploy",
                      workFolder="_work", ephemeral=True)
        config.update(changes)
        code = script({"run": SCRIPT.read_text()})
        prompts = [b"Enter registration ", b"token: ", MARKER.encode(),
                   b"Enter the name of the runner group", b""]
        log = io.StringIO()
        with (patch.dict(sys.modules, pty=SimpleNamespace(fork=lambda: (child, 29))),
              patch.object(sys, "argv", ["-", "fixture/deploy", "runner-core", "label-core"]),
              patch.object(os, "fdopen", return_value=io.BytesIO(MARKER.encode())),
              patch.object(os, "read", side_effect=prompts),
              patch.object(os, "write", side_effect=lambda fd, data: len(data)) as send,
              patch.object(os, "close"), patch.object(os, "waitpid", return_value=(child, status)),
              patch.object(signal, "alarm", create=True), patch.object(Path, "read_bytes", return_value=c4_bytes(config)),
              redirect_stderr(log), redirect_stdout(log)):
            try:
                exec(code, {})
            finally:
                self.assertNotIn(MARKER, log.getvalue())
        self.assertEqual([x.args for x in send.call_args_list], [(29, MARKER.encode() + b"\r"), (29, b"\r")])

    def test_registration_sentinel_and_readback(self):
        self.register()
        for changes in (dict(agentName="other"), dict(gitHubUrl="other"), dict(ephemeral=False),
                        dict(workFolder="other"), dict(status=1)):
            with self.subTest(changes=changes), self.assertRaisesRegex(SystemExit, "RUNNER_REGISTRATION_HELD"):
                self.register(**changes)
