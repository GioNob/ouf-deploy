"""C7 and isolated initial A2 installation. No host configuration or network."""
from contextlib import contextmanager, nullcontext, redirect_stdout
from datetime import datetime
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
        self.journal = Path(self.cfg["paths"]["journal"])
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

    def approve(self, plan, **changes):
        digest = plan["planSha256"]
        review = {"contract": "ouf.a2-initial-review.v1", "decision": "APPROVED",
                  "hostId": plan["hostId"], "deployCommit": plan["deployCommit"],
                  "planSha256": digest, "reviewRef": "ref:review/" + digest,
                  "runId": 10, "runAttempt": 1, "jobId": 20}
        path = self.journal / f"a2-review-{digest}.json"
        path.write_bytes(c4_bytes({**review, **changes}))
        path.chmod(0o600)
        return path

    def apply_reviewed(self):
        plan = self.cli()
        self.approve(plan)
        return self.cli("apply", plan["planSha256"])

    def test_digest_alone_never_authorizes_apply(self):
        digest = self.cli()["planSha256"]
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "INITIAL_REVIEW"):
            self.cli("apply", digest)
        self.assertEqual(self.snapshot(), before)
        self.visudo.assert_not_called()

    def test_review_bound_to_approved_job_host_commit_and_digest(self):
        plan = self.cli()
        for change in ({"hostId": "other"}, {"deployCommit": "d" * 40},
                       {"planSha256": "0" * 64}, {"decision": "DENIED"},
                       {"reviewRef": ""}, {"jobId": True}, {"extra": 1}):
            self.approve(plan, **change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "INITIAL_REVIEW"):
                self.cli("apply", plan["planSha256"])
        self.visudo.assert_not_called()
        self.assertFalse(self.inst.RULE.exists())

    def test_review_custody_and_recheck_under_lock(self):
        plan = self.cli()
        path = self.approve(plan)
        digest = plan["planSha256"]
        for mapping, value in ((self.owners, self.uid), (self.unsafe, 0o040)):
            with patch.dict(mapping, {path: value}), self.assertRaisesRegex(ValueError, "INITIAL_REVIEW"):
                self.cli("apply", digest)
        original = path.read_bytes()
        path.write_bytes(b'{"decision":"APPROVED",' + original[1:])
        with self.assertRaisesRegex(ValueError, "INITIAL_REVIEW"):
            self.cli("apply", digest)
        path.write_bytes(original)

        @contextmanager
        def revoke(**kwargs):
            path.unlink()
            yield
        self.lock.side_effect = revoke
        with self.assertRaisesRegex(ValueError, "INITIAL_REVIEW"):
            self.cli("apply", digest)
        self.visudo.assert_not_called()
        self.assertFalse(list(self.journal.iterdir()))

    def test_v6_intent_sync_failure_prevents_install(self):
        with patch.object(self.inst, "sync_dir", side_effect=OSError), self.assertRaises(OSError):
            self.apply_reviewed()
        self.visudo.assert_not_called()
        self.assertFalse(self.inst.ROOT.exists())
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()

    def test_v6_interrupted_result_after_publication_stops_replay(self):
        native_open = Path.open

        def interrupt(path, *args, **kwargs):
            if path.name.endswith(".result.json") and args == ("xb",):
                raise OSError()
            return native_open(path, *args, **kwargs)

        with patch.object(Path, "open", interrupt), self.assertRaises(OSError):
            self.apply_reviewed()
        self.assertTrue(self.inst.RULE.exists())
        original = self.snapshot()
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()
        self.assertEqual(self.snapshot(), original)

    def test_v6_chain_and_private_receipt_checked_before_unchanged(self):
        self.inst.ROOT.mkdir(mode=0o700)
        self.apply_reviewed()
        self.apply_reviewed()
        path = self.journal / "a2-initial-00000001.result.json"
        with patch.dict(self.owners, {path: self.uid}), self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()
        result = json.loads(path.read_bytes())
        result["durationMs"] += 1
        path.write_bytes(c4_bytes(result))
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()

    def test_v6_last_receipt_times_cannot_be_rewritten(self):
        self.apply_reviewed()
        result = self.apply_reviewed()
        path = self.journal / "a2-initial-00000002.result.json"
        for change in ({"finishedAt": ""}, {"finishedAt": "2099-01-01T00:00:00Z"},
                       {"durationMs": result["durationMs"] + 1}):
            with self.subTest(change=change):
                path.write_bytes(c4_bytes({**result, **change}))
                with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
                    self.cli()

    def test_v6_lost_tail_cannot_reuse_retained_review(self):
        self.apply_reviewed()
        second = self.apply_reviewed()
        digest = second["planSha256"]
        self.assertTrue((self.journal / f"a2-review-{digest}.json").is_file())
        for kind in ("intent", "result"):
            (self.journal / f"a2-initial-00000002.{kind}.json").unlink()
        before = self.snapshot()
        self.visudo.reset_mock()
        for mode in ("plan", "apply"):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
                self.cli(mode, digest if mode == "apply" else None)
        self.visudo.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def test_v6_times_must_be_utc_even_with_consistent_digests(self):
        result = self.apply_reviewed()
        intent_path = self.journal / "a2-initial-00000001.intent.json"
        result_path = self.journal / "a2-initial-00000001.result.json"
        seal = self.inst.ROOT / "a2-initial-00000001.closed.json"
        intent = json.loads(intent_path.read_bytes())
        start, end = "2026-01-01T00:00:00Z", "2026-01-01T00:00:01.123+00:00"

        def rewrite(begin, finish):
            updated = dict(intent, startedAt=begin)
            receipt = dict(result, startedAt=begin, finishedAt=finish, intentSha256=sha(updated))
            intent_path.write_bytes(c4_bytes(updated))
            result_path.write_bytes(c4_bytes(receipt))
            seal.write_bytes(c4_bytes({"attempt": 1, "receiptSha256": sha(receipt)}))

        rewrite(start, end)
        self.assertEqual(self.cli()["attempt"], 2)
        for invalid in ("", "2026-02-30T00:00:00Z", "2026-01-01 00:00:00Z",
                        "2026-01-01T00:00:00", "2026-01-01T00:00:00+01:00"):
            for begin, finish in ((invalid, end), (start, invalid)):
                with self.subTest(begin=begin, finish=finish):
                    rewrite(begin, finish)
                    with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
                        self.cli()

    def test_v6_clock_regression_cannot_close_a_success(self):
        self.apply_reviewed()
        ticks = iter((1, 0))

        class Clock(datetime):
            @classmethod
            def now(cls, tz):
                return cls(2026, 1, 1, second=next(ticks), tzinfo=tz)

        with patch("datetime.datetime", Clock), self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.apply_reviewed()
        result = json.loads((self.journal / "a2-initial-00000002.result.json").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        self.assertFalse((self.inst.ROOT / "a2-initial-00000002.closed.json").exists())

    def test_v6_seal_checked_under_lock_and_never_rebuilt(self):
        first = self.apply_reviewed()
        seal = self.inst.ROOT / "a2-initial-00000001.closed.json"
        self.assertEqual(seal.read_bytes(), c4_bytes({"attempt": 1, "receiptSha256": sha(first)}))
        next_plan = self.cli()
        self.approve(next_plan)
        self.visudo.reset_mock()
        for mapping, value in ((self.owners, self.uid), (self.unsafe, 0o040)):
            with patch.dict(mapping, {seal: value}), self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
                self.cli()

        @contextmanager
        def truncate(**kwargs):
            seal.unlink()
            yield
        self.lock.side_effect = truncate
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli("apply", next_plan["planSha256"])
        self.visudo.assert_not_called()
        self.assertFalse(seal.exists())

    def test_v6_interrupted_seal_prevents_success_and_replay(self):
        plan = self.cli()
        self.approve(plan)
        native_open = Path.open

        def interrupt(path, *args, **kwargs):
            if path.name.endswith(".closed.json") and args == ("xb",):
                raise OSError()
            return native_open(path, *args, **kwargs)

        with patch.object(Path, "open", interrupt), patch("builtins.print") as output:
            with self.assertRaises(OSError):
                self.cli("apply", plan["planSha256"])
            output.assert_not_called()
        self.assertTrue((self.journal / "a2-initial-00000001.result.json").is_file())
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()

    def test_v6_result_collision_never_overwrites_evidence(self):
        path = self.journal / "a2-initial-00000001.result.json"

        def collision(*args):
            if self.inst.RULE.exists():
                path.write_bytes(b"partial")
        self.visudo.side_effect = collision
        with self.assertRaises(FileExistsError):
            self.apply_reviewed()
        self.assertEqual(path.read_bytes(), b"partial")
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()

    def test_v6_intent_precedes_publication_and_receipt_survives_lost_stdout(self):
        plan = self.cli()
        self.approve(plan)
        intent = self.journal / "a2-initial-00000001.intent.json"
        receipt = self.journal / "a2-initial-00000001.result.json"

        def verify_intent(*args):
            if self.inst.RULE.exists():
                self.assertEqual(json.loads(intent.read_bytes())["plan"], plan)
                self.assertFalse(receipt.exists())

        self.visudo.side_effect = verify_intent
        with patch("builtins.print", side_effect=BrokenPipeError), self.assertRaises(BrokenPipeError):
            self.cli("apply", plan["planSha256"])
        self.assertTrue(self.inst.RULE.exists())
        result = json.loads(receipt.read_bytes())
        self.assertEqual(result["intentSha256"], sha(json.loads(intent.read_bytes())))
        self.assertEqual(result["planSha256"], plan["planSha256"])
        self.assertEqual(result["readback"], "VERIFIED")
        self.assertEqual(self.cli()["previousReceiptSha256"], sha(result))
        receipt.unlink()
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()

    def test_v6_conforming_files_without_journal_are_not_adopted(self):
        self.apply_reviewed()
        for record in self.journal.glob("a2-initial-*"):
            record.unlink()
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()

    def test_empty_root_and_absent_root_require_separate_reviews(self):
        absent = self.cli()
        self.inst.ROOT.mkdir(mode=0o700)
        empty = self.cli()
        self.assertNotEqual(absent["planSha256"], empty["planSha256"])
        self.assertEqual(empty["root"]["before"], {"uid": 0, "mode": "0o700"})
        self.assertEqual(absent["root"]["action"], "create")
        self.approve(empty)
        self.inst.ROOT.rmdir()
        with self.assertRaisesRegex(ValueError, "INSTALL_PLAN_DRIFT"):
            self.cli("apply", empty["planSha256"])
        self.assertFalse(self.inst.ROOT.exists())

    def test_reviewed_empty_root_never_recreated_during_publication(self):
        self.inst.ROOT.mkdir(mode=0o700)
        self.visudo.side_effect = lambda *args: self.inst.ROOT.rmdir() if not args else None
        with self.assertRaises(FileNotFoundError):
            self.apply_reviewed()
        self.assertFalse(self.inst.ROOT.exists())
        self.assertFalse(self.inst.RULE.exists())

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
        digest = plan["planSha256"]
        self.assertEqual(digest, sha({k: v for k, v in plan.items() if k != "planSha256"}))
        self.approve(plan)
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
        repeat = self.cli()
        self.assertTrue(all(v["action"] == "unchanged" for v in repeat["files"].values()))
        self.approve(repeat)
        before = self.snapshot()
        with patch.object(os, "replace") as replace:
            receipt = self.cli("apply", repeat["planSha256"])
            replace.assert_not_called()
        self.assertEqual(receipt["status"], "UNCHANGED")
        self.assertEqual(receipt["previousReceiptSha256"], repeat["previousReceiptSha256"])
        after = self.snapshot()
        self.assertEqual(before, {path: after[path] for path in before})
        self.assertEqual(set(after) - set(before), {
            self.journal / "a2-initial-00000002.intent.json",
            self.journal / "a2-initial-00000002.result.json",
            i.ROOT / "a2-initial-00000002.closed.json",
        })
        self.assertEqual(self.cli()["previousReceiptSha256"], sha(receipt))
        with self.assertRaisesRegex(ValueError, "INSTALL_PLAN_DRIFT"):
            self.cli("apply", repeat["planSha256"])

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

    def duplicate_revision_plans(self, commit):
        self.inst.ROOT.mkdir(mode=0o700)
        profile = self.inst.ROOT / "profile.json"
        profile.write_bytes(b'{"revision":1,' + c4_bytes({**self.cfg, "deployCommit": commit})[1:])
        profile.chmod(0o600)
        for kind in ("initial", "promotion"):
            args = ["plan", str(profile), "--profile-kind", kind]
            if kind == "promotion":
                args.extend(["--operation", "host-inventory", "--target-id", "core"])
            yield kind, args

    def test_duplicate_revision_reports_initial_code_and_field(self):
        for kind, args in self.duplicate_revision_plans(self.head):
            with self.subTest(kind=kind):
                with self.assertRaises(ValueError) as caught:
                    self.inst.main(args)
                self.assertEqual(getattr(caught.exception, "initial_error", None),
                                 {"status": "HELD", "code": "INITIAL_DUPLICATE_KEY", "field": "$"})

    def test_invalid_commit_precedes_duplicate_revision(self):
        for kind, args in self.duplicate_revision_plans("invalid"):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "^COMMIT_REQUIRED$"):
                self.inst.main(args)
        self.git.assert_not_called()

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

    def test_v6_sudoers_rejection_before_publication(self):
        self.visudo.side_effect = [None, OSError()]
        with self.assertRaises(OSError):
            self.apply_reviewed()
        self.assertFalse(self.inst.RULE.exists())
        self.assertFalse(self.inst.ENTRY.exists())
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()

    def test_v6_sudoers_rollback_requires_reconciliation(self):
        self.visudo.side_effect = [None, None, OSError()]
        with self.assertRaises(OSError):
            self.apply_reviewed()
        self.assertFalse(self.inst.RULE.exists())
        self.assertFalse(self.inst.ENTRY.exists())
        self.assertFalse(any(self.inst.ROOT.iterdir()))
        result = json.loads((self.journal / "a2-initial-00000001.result.json").read_bytes())
        self.assertEqual(result["status"], "UNCERTAIN")
        with self.assertRaisesRegex(ValueError, "INITIAL_RECONCILIATION"):
            self.cli()

    def test_installed_operation_closed_and_rechecks_local_facts(self):
        evidence = self.apply_reviewed()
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
        def intervene(*args):
            if self.inst.RULE.exists():
                self.unsafe[self.tmp / "journal"] = 0o022
        self.visudo.side_effect = intervene
        with self.assertRaisesRegex(ValueError, "INITIAL_DIRECTORY"):
            self.apply_reviewed()
        self.assertFalse(self.inst.RULE.exists())
        self.assertFalse(self.inst.ENTRY.exists())
        self.unsafe.clear()
        (self.inst.ROOT / "lock").touch(mode=0o600)
        with self.assertRaisesRegex(ValueError, "INITIAL_PARTIAL_INSTALL"):
            self.cli()

    def test_installed_entry_checks_stdin_lock_and_profile_before_dispatch(self):
        i = self.inst
        self.apply_reviewed()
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
