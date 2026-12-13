"""C7 and isolated initial A2 installation. No host configuration or network."""
from contextlib import contextmanager, nullcontext, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from site_profile_fixture import approved, c4_bytes, facts_by_host, sha, v1, v3

ROOT = Path(__file__).resolve().parents[1]
with patch.object(sys, "path", [str(ROOT), *sys.path]):
    from tools.privileged_executor import bootstrap
    from tools.site_profile.generate import build


class Initial(unittest.TestCase):
    def batch(self, profile):
        def write(name, value):
            path = self.tmp / name
            path.write_bytes(c4_bytes(value))
            return path
        manifest = approved(profile)
        facts = [(write(k, v), sha(v)) for k, v in facts_by_host(profile).items()]
        return build(write("site", profile), write("manifest", manifest), facts)

    def setUp(self):
        self.tmp = tmp = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        spec = importlib.util.spec_from_file_location("installer", ROOT / "scripts/install-ouf-a2.py")
        self.inst = i = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(i)
        i.ROOT, i.ENTRY, i.RULE, i.REPO = (tmp / name for name in ("a2", "entry", "rule", "clone"))
        self.path = tmp / "policy"
        self.cfg = bootstrap.initial_profile(self.batch(v1()), "core")
        # Map POSIX fixture directories into this sandbox, also on Windows.
        self.cfg["paths"] = {k: str(tmp / Path(v).name) for k, v in self.cfg["paths"].items()}
        for path in self.cfg["paths"].values():
            Path(path).mkdir(mode=0o700)
        (i.REPO / ".git").mkdir(mode=0o700)
        self.path.write_bytes(c4_bytes(self.cfg))
        self.path.chmod(0o600)
        self.head = self.cfg["deployCommit"]
        self.uid = 1234
        self.hostname = self.cfg["dnsName"]
        self.enterContext(patch.dict(sys.modules, pwd=SimpleNamespace(
            getpwnam=lambda name: SimpleNamespace(pw_uid=self.uid))))
        self.enterContext(patch.object(os, "uname", create=True,
                                       side_effect=lambda: SimpleNamespace(nodename=self.hostname)))
        self.enterContext(patch.object(os, "geteuid", create=True, return_value=0))
        self.enterContext(patch.object(i, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=True))))
        self.enterContext(patch.object(os, "umask"))
        self.visudo = self.enterContext(patch.object(i, "visudo"))
        self.lock = self.enterContext(patch.object(i, "installation_lock", return_value=nullcontext()))
        self.git = self.enterContext(patch.object(subprocess, "check_output", side_effect=self.blob))
        # Simulate only the POSIX metadata and directory sync missing on the test host.
        self.unsafe = {}
        self.owners = {tmp / k: self.uid for k in ("runner", "inbox")}
        native_stat, modes = Path.stat, {}

        def metadata(path, *args, **kwargs):
            result = native_stat(path, *args, **kwargs)
            mode = result.st_mode
            if os.name == "nt":
                mode = stat.S_IFMT(mode) | (0o700 if stat.S_ISDIR(mode) else modes.get(result.st_ino, 0o600))
            if path in tmp.parents:
                mode = stat.S_IFDIR | 0o755
            mode |= self.unsafe.get(path, 0)
            return os.stat_result((mode, *result[1:4], self.owners.get(path, 0), *result[5:]))

        self.enterContext(patch.object(Path, "stat", metadata))
        if os.name == "nt":
            self.enterContext(patch.object(i, "sync_dir"))
            self.enterContext(patch.object(os, "fchmod", create=True,
                side_effect=lambda fd, mode: modes.update({os.fstat(fd).st_ino: mode})))

    def blob(self, argv, **kwargs):
        self.assertEqual(argv[:3], ["/usr/bin/git", "-C", str(self.inst.REPO)])
        self.assertEqual(kwargs["env"]["GIT_NO_LAZY_FETCH"], "1")
        if argv[-2:] == ["rev-parse", "HEAD"]:
            return self.head.encode()
        commit, name = argv[-1].split(":")
        self.assertEqual(commit, self.head)
        self.assertIn(name, ("scripts/install-ouf-a2.py", "tools/privileged_executor/bootstrap.py"))
        return (ROOT / name).read_bytes()

    def cli(self, mode="plan", digest=None):
        args = [mode, str(self.path), "--profile-kind", "initial"]
        if digest:
            args.extend(["--plan-sha256", digest])
        with redirect_stdout(io.StringIO()) as out:
            self.inst.main(args)
        return json.loads(out.getvalue())

    def snapshot(self):
        return {p: (p.stat().st_ino, p.stat().st_mode, p.read_bytes() if p.is_file() else None)
                for p in self.tmp.rglob("*")}

    def test_v1_plan_repeat_and_installed_imports(self):
        i = self.inst
        original = self.snapshot()
        plan = self.cli()
        self.assertEqual(original, self.snapshot())
        self.lock.assert_not_called()
        self.visudo.assert_not_called()
        self.assertEqual(plan["status"], "PLANNED")
        self.assertEqual(plan["operations"], ["bootstrap-check"])
        self.assertEqual(set(plan["files"]), {str(p) for p in
                         (i.ENTRY, i.RULE, i.ROOT / "lock", i.ROOT / "profile.json")})
        for key in ("runId", "reviewRef", "cid", "oldImage", "runbooks", "token"):
            self.assertNotIn(f'"{key}"'.encode(), c4_bytes(plan))
        digest = plan.pop("planSha256")
        self.assertEqual(digest, sha(plan))
        self.assertEqual(self.cli("apply", digest)["readback"], "VERIFIED")
        self.lock.assert_called_once_with(nonblocking=True)
        self.assertEqual(self.visudo.call_count, 3)
        self.assertEqual(self.visudo.call_args_list[1].args[0], "-f")
        self.assertEqual(i.RULE.read_text(), f'fixture ALL=(root) NOPASSWD: NOSETENV: {i.ENTRY} ""\n')
        self.assertEqual((i.ROOT / "profile.json").read_bytes(), c4_bytes(self.cfg))
        self.assertEqual(stat.S_IMODE(i.RULE.stat().st_mode), 0o440)
        subprocess.run([sys.executable, "-I", "-B", "-c",
                        "import runpy,sys; m=runpy.run_path(sys.argv[1]);"
                        "assert m['OPERATIONS']==('bootstrap-check',);"
                        "assert not {'pipeline','module_operation','mandate'}.intersection(sys.modules)",
                        str(i.ENTRY)], check=True, cwd=self.tmp)
        before = self.snapshot()
        repeat = self.cli()
        self.assertTrue(all(v["action"] == "unchanged" for v in repeat["files"].values()))
        with patch.object(os, "replace") as replace:
            self.cli("apply", repeat["planSha256"])
            replace.assert_not_called()
        self.assertEqual(before, self.snapshot())

    def test_v2_v3_per_host_projection_and_predecessor_denial(self):
        for source in v3():
            batch = self.batch(source)
            for key, host in source["hosts"].items():
                cfg = bootstrap.initial_profile(batch, key)
                self.assertEqual(cfg["runnerName"], host["runnerName"])
                self.assertEqual(cfg["factsSha256"], batch["plan"]["inputs"]["factsSha256"][key])
                self.assertNotIn("iam", cfg)
                self.assertNotIn("modules", cfg)
            batch["hosts"]["core"]["restart"]["unexpected"] = {}
            with self.assertRaisesRegex(ValueError, "INITIAL_PREDECESSOR"):
                bootstrap.initial_profile(batch, "core")

    def test_closed_profile_no_inference_or_duplicate(self):
        with self.assertRaisesRegex(ValueError, "INSTALL_PROFILE_FIELDS"):
            self.inst.main(["plan", str(self.path)])
        for key in self.cfg:
            self.path.write_bytes(c4_bytes({k: v for k, v in self.cfg.items() if k != key}))
            with self.subTest(key=key), self.assertRaises((ValueError, KeyError)):
                self.cli()
        for change in ({"queue": {}}, {"operations": ["sign"]}, {"revision": True},
                       {"predecessor": "UNKNOWN"}, {"runnerAccount": "bad ALL"},
                       {"paths": dict(self.cfg["paths"], journal=self.cfg["paths"]["inbox"])}):
            self.path.write_bytes(c4_bytes({**self.cfg, **change}))
            with self.assertRaises(ValueError):
                self.cli()
        self.path.write_bytes(b'{"revision":1,' + c4_bytes(self.cfg)[1:])
        with self.assertRaisesRegex(ValueError, "INITIAL_DUPLICATE_KEY"):
            self.cli()
        self.assertFalse(self.inst.RULE.exists())

    def test_v5_order_and_changed_inputs(self):
        digest = self.cli()["planSha256"]
        self.path.write_bytes(json.dumps(dict(reversed(self.cfg.items()))).encode())
        self.assertEqual(digest, self.cli()["planSha256"])
        for key in bootstrap.PINS:
            self.path.write_bytes(c4_bytes({**self.cfg, key: "a" * 64}))
            with self.assertRaisesRegex(ValueError, "INSTALL_PLAN_DRIFT"):
                self.cli("apply", digest)
        self.head = "c" * 40
        with self.assertRaisesRegex(ValueError, "CHECKOUT_COMMIT_DRIFT"):
            self.cli()
        self.assertFalse(self.inst.RULE.exists())

    def test_pinned_installer_and_private_diagnostic(self):
        def altered(argv, **kwargs):
            if argv[-1].endswith(":scripts/install-ouf-a2.py"):
                return b"other"
            return self.blob(argv, **kwargs)
        self.git.side_effect = altered
        with self.assertRaisesRegex(ValueError, "BOOTSTRAP_DRIFT"):
            self.cli()
        self.git.side_effect = self.blob
        self.path.write_bytes(c4_bytes({**self.cfg, "factsSha256": "SYNTHETIC_PRIVATE_INPUT"}))
        with self.assertRaises(ValueError) as caught:
            self.cli()
        self.assertEqual(caught.exception.initial_error,
                         {"status": "HELD", "code": "INITIAL_PINS", "field": "$.factsSha256"})
        self.assertFalse(self.inst.RULE.exists())

    def test_digest_contention_and_change_under_lock(self):
        digest = self.cli()["planSha256"]
        with self.assertRaisesRegex(ValueError, "INSTALL_PLAN_DRIFT"):
            self.cli("apply", "0" * 64)
        self.lock.assert_not_called()
        self.lock.side_effect = BlockingIOError
        with self.assertRaises(BlockingIOError):
            self.cli("apply", digest)

        @contextmanager
        def drift(**kwargs):
            self.path.write_bytes(c4_bytes({**self.cfg, "revision": 2}))
            yield
        self.lock.side_effect = drift
        with self.assertRaisesRegex(ValueError, "INSTALL_PLAN_DRIFT"):
            self.cli("apply", digest)
        self.visudo.assert_not_called()
        self.assertFalse(self.inst.RULE.exists())

    def test_host_account_roots_and_permissions(self):
        self.hostname = "other.invalid"
        with self.assertRaisesRegex(ValueError, "INITIAL_HOST_DRIFT"):
            self.cli()
        self.hostname = self.cfg["dnsName"]
        self.uid = 0
        with self.assertRaisesRegex(ValueError, "INITIAL_HOST_DRIFT"):
            self.cli()
        self.uid = 1234
        for path in (self.tmp, self.path, self.inst.REPO, self.tmp / "inbox", self.tmp / "journal"):
            with patch.dict(self.unsafe, {path: 0o022}), self.assertRaises(ValueError):
                self.cli()
        self.inst.ROOT.mkdir(mode=0o700)
        (self.inst.ROOT / "books").mkdir()
        with self.assertRaisesRegex(ValueError, "INITIAL_ROOT_OCCUPIED"):
            self.cli()
        self.assertFalse(self.inst.RULE.exists())

    def test_v6_sudoers_rejection_and_rollback(self):
        digest = self.cli()["planSha256"]
        for calls in (2, 3):
            self.visudo.side_effect = [None] * (calls - 1) + [OSError()]
            with self.assertRaises(OSError):
                self.cli("apply", digest)
            self.assertFalse(self.inst.RULE.exists())
            self.assertFalse(self.inst.ENTRY.exists())
        self.assertFalse(any(self.inst.ROOT.iterdir()))
        self.visudo.side_effect = None
        self.assertEqual(self.cli("apply", self.cli()["planSha256"])["readback"], "VERIFIED")

    def test_installed_operation_closed_and_rechecks_local_facts(self):
        evidence = self.cli("apply", self.cli()["planSha256"])
        installed = runpy.run_path(str(self.inst.ENTRY))
        request = {"operation": "bootstrap-check", "hostId": "core", "runnerName": self.cfg["runnerName"]}

        def execute(**changes):
            return installed["dispatch"](c4_bytes({**request, **changes}), self.cfg,
                                         self.inst.ROOT, self.inst.ENTRY, evidence["preconditionsSha256"])
        with patch.dict(os.environ, SUDO_USER="fixture", SUDO_UID=str(self.uid)):
            self.assertEqual(execute()["status"], "VERIFIED")
            for op in ("module-release", "module-install", "cutover", "sign", "exec", "apply", ""):
                with self.assertRaisesRegex(ValueError, "INITIAL_REQUEST"):
                    execute(operation=op)
            for field in ("token", "command", "args", "runnerName", "hostId"):
                with self.assertRaisesRegex(ValueError, "INITIAL_REQUEST"):
                    execute(**{field: "other"})
            with patch.dict(os.environ, SUDO_UID="0"), self.assertRaisesRegex(ValueError, "INITIAL_RUNNER"):
                execute()
            self.uid += 1
            with patch.dict(self.owners, {self.tmp / k: self.uid for k in ("runner", "inbox")}), \
                    self.assertRaisesRegex(ValueError, "INITIAL_PRECONDITIONS_DRIFT"):
                execute()
            self.uid -= 1
            self.unsafe[self.tmp / "journal"] = 0o020
            with self.assertRaisesRegex(ValueError, "INITIAL_DIRECTORY"):
                execute()

    def test_readback_drift_rolls_back_and_partial_state_is_not_adopted(self):
        digest = self.cli()["planSha256"]
        def intervene(*args):
            if self.inst.RULE.exists():
                self.unsafe[self.tmp / "journal"] = 0o022
        self.visudo.side_effect = intervene
        with self.assertRaisesRegex(ValueError, "INITIAL_DIRECTORY"):
            self.cli("apply", digest)
        self.assertFalse(self.inst.RULE.exists())
        self.assertFalse(self.inst.ENTRY.exists())
        self.unsafe.clear()
        (self.inst.ROOT / "lock").touch(mode=0o600)
        with self.assertRaisesRegex(ValueError, "INITIAL_PARTIAL_INSTALL"):
            self.cli()

    def test_installed_entry_checks_stdin_lock_and_profile_before_dispatch(self):
        i = self.inst
        self.cli("apply", self.cli()["planSha256"])
        raw = c4_bytes({"operation": "bootstrap-check", "hostId": "core", "runnerName": self.cfg["runnerName"]})
        native_open = os.open
        def open_parent(path, flags, *args, **kwargs):
            return 999 if path == i.ROOT.parent else native_open(path, flags, *args, **kwargs)
        calls = []
        locks = SimpleNamespace(LOCK_SH=1, LOCK_EX=2, LOCK_NB=4, flock=lambda fd, mode: calls.append(mode))
        self.enterContext(patch.dict(sys.modules, fcntl=locks))
        self.enterContext(patch.object(os, "O_DIRECTORY", 0, create=True))
        self.enterContext(patch.object(os, "open", side_effect=open_parent))
        self.enterContext(patch.dict(os.environ, SUDO_USER="fixture", SUDO_UID=str(self.uid)))
        code = compile(i.ENTRY.read_bytes(), str(i.ENTRY), "exec")
        def launch(request, *argv):
            runtime = SimpleNamespace(flags=SimpleNamespace(isolated=True), argv=[str(i.ENTRY), *argv],
                                      stdin=SimpleNamespace(buffer=io.BytesIO(request)), exit=sys.exit)
            with patch.dict(sys.modules, sys=runtime), redirect_stdout(io.StringIO()) as out:
                exec(code, {"__name__": "__main__"})
            return json.loads(out.getvalue())
        self.assertEqual(launch(raw)["status"], "VERIFIED")
        self.assertEqual(calls, [5, 6])
        for request in (b"", b" " * 8193, b'{"operation":"exec",' + raw[1:]):
            with self.assertRaisesRegex(SystemExit, "INITIAL_REQUEST_DENIED"):
                launch(request)
        with self.assertRaisesRegex(SystemExit, "INITIAL_REQUEST_DENIED"):
            launch(raw, "adopt")
        (i.ROOT / "profile.json").write_bytes(c4_bytes({**self.cfg, "revision": 2}))
        with self.assertRaisesRegex(SystemExit, "INITIAL_REQUEST_DENIED"):
            launch(raw)
