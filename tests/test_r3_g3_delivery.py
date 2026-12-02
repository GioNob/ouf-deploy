"""The VPS source delivery uses the approved commit and has an isolated closure."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "ops/vps/r3-g3-delivery.py"
SPEC = importlib.util.spec_from_file_location("r3_g3_delivery", TOOL)
D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)
SOURCE = "scripts/example.py"
BODY = b"print('hello')\n"
ENTRIES = (
    "issue-semantic-provider-operation-authorization",
    "upgrade-semantic-provider-r3", "operate-semantic-provider-r3", "probe-semantic-provider-c",
    "reboot-receipt",
)


class FixtureGit(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(TemporaryDirectory())
        self.repo = Path(scratch).resolve()
        self.git("init", "--quiet")
        self.git("config", "core.autocrlf", "false")

    def git(self, *args, data=None):
        return subprocess.run(["git", "-C", str(self.repo), *args], input=data,
                              check=True, capture_output=True, timeout=15).stdout

    def fixture(self, raw=BODY, mode="100644"):
        self.git("fast-import", "--quiet", data=(
            b"blob\nmark :1\ndata %d\n" % len(raw) + raw + b"\n"
            b"commit refs/heads/delivery-fixture\ncommitter Fixture <fixture@example.invalid> 1 +0000\n"
            b"data 7\nfixture\nM " + mode.encode("ascii") + b" :1 " + SOURCE.encode("ascii") + b"\ndone\n"))
        self.git("checkout", "--quiet", "delivery-fixture")
        return self.git("rev-parse", "HEAD").decode("ascii").strip()

    def test_pinned_lf_sources_and_wrong_pin(self):
        pin = self.fixture()
        self.assertEqual(D.pinned_sources(self.repo, pin, [SOURCE]), {SOURCE: BODY})
        for bad in ("HEAD", pin[:12], "0" * 40, "a" * 40):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_PIN"):
                D.pinned_sources(self.repo, bad, [SOURCE])

    def test_tracked_and_untracked_changes_are_rejected(self):
        pin = self.fixture()
        path = self.repo / SOURCE
        path.write_bytes(BODY + b"# modified\n")
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_DIRTY"):
            D.pinned_sources(self.repo, pin, [SOURCE])
        path.write_bytes(BODY)
        (self.repo / "untracked.txt").touch()
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_DIRTY"):
            D.pinned_sources(self.repo, pin, [SOURCE])
        (self.repo / "untracked.txt").unlink()
        new_object = self.git("hash-object", "-w", "--stdin", data=b"# staged\n").decode("ascii").strip()
        self.git("update-index", "--cacheinfo", f"100644,{new_object},{SOURCE}")
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_DIRTY"):
            D.pinned_sources(self.repo, pin, [SOURCE])

    def test_clean_crlf_checkout_is_still_rejected(self):
        self.git("config", "core.autocrlf", "true")
        pin = self.fixture()
        self.assertIn(b"\r\n", (self.repo / SOURCE).read_bytes())
        self.assertFalse(self.git("status", "--porcelain"))
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_NON_LF_CHECKOUT"):
            D.pinned_sources(self.repo, pin, [SOURCE])

    def test_non_lf_blob_rejected(self):
        pin = self.fixture(BODY.replace(b"\n", b"\r\n"))
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_NON_LF_BLOB"):
            D.pinned_sources(self.repo, pin, [SOURCE])

    def test_missing_and_nonregular_sources_rejected(self):
        pin = self.fixture(b"target", mode="120000")
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_SOURCE_TYPE"):
            D.pinned_sources(self.repo, pin, [SOURCE])
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_SOURCE_MISSING"):
            D.pinned_sources(self.repo, pin, ["scripts/absent.py"])


class DeliveryContract(unittest.TestCase):
    def test_manifest_is_sorted_byte_stable_and_does_not_bind_absolute_paths(self):
        pin = "f" * 40
        files = {"tools/z.py": b"", "scripts/a.py": BODY}
        raw = D.manifest(pin, files)
        self.assertEqual(raw, D.manifest(pin, dict(reversed(list(files.items())))))
        self.assertTrue(D.lf(raw))
        self.assertEqual(json.loads(raw), {"schema": "ouf.r3-g3-delivery/v1", "commit": pin, "files": [
            {"path": "scripts/a.py", "sha256": hashlib.sha256(BODY).hexdigest()},
            {"path": "tools/z.py", "sha256": hashlib.sha256(b"").hexdigest()},
        ]})

    def test_reviewed_delivery_tools_match_the_seal(self):
        sealed = json.loads((ROOT / "tests/fixtures/r3-g3-delivery-tool-sha256.json").read_bytes())
        self.assertEqual(set(sealed), {f"ops/vps/r3-g3-delivery.{ext}" for ext in ("sh", "py", "sources")})
        vm_sources = (ROOT / "tests/vm/g3/sources.txt").read_text().splitlines()
        self.assertTrue(sealed.keys() <= set(vm_sources))
        for path, digest in sealed.items():
            raw = (ROOT / path).read_bytes()
            self.assertTrue(D.lf(raw), path)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest, path)

    def test_commit_closure_runs_in_isolation(self):
        paths = D.source_paths()

        def read_owned_elsewhere(repo, *args, data=None):
            # The Windows sandbox reads a worktree owned by its host user.
            return subprocess.check_output(
                ["git", "-c", f"safe.directory={repo.as_posix()}", "-C", str(repo), *args],
                input=data, timeout=30,
            )

        with patch.object(D, "git", side_effect=read_owned_elsewhere):
            pin = D.git(ROOT, "rev-parse", "HEAD").decode("ascii").strip()
            sources = D.commit_sources(ROOT, pin, paths)
        with TemporaryDirectory() as temp:
            tree = Path(temp)
            for name, raw in sources.items():
                target = tree / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)

            def python(*args):
                result = subprocess.run([sys.executable, "-I", "-B", *args], cwd=tree,
                                        capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

            for entry in ENTRIES:
                with self.subTest(entry=entry):
                    python(tree / f"scripts/{entry}.py", "--help")
            python("-c", """
import sys
sys.path.insert(0, ".")
from tools.semantic_lease_kernel_migration.cli import arguments
arguments(["--help"])
""")
            python("-c", """
import runpy, sys
sys.path.insert(0, ".")
runpy.run_module("tools.semantic_lease_kernel_migration.g3_reconcile", run_name="__main__")
""", "--help")
            python("-c", """
from pathlib import Path
import sys
sys.path.insert(0, ".")
from tools.semantic_provider_r3 import compose, volatile_restore
from tools.semantic_lease_kernel_migration.native_g3 import NativeG3
paths = compose.transition_inputs(compose.DATA_INPUTS_V25)[1]
assert all(Path(p).is_file() for p in paths)
assert callable(volatile_restore.historical().V1.main)
assert NativeG3
""")

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "Linux root publication")
    def test_publish_reuses_exact_tree_and_refuses_drift(self):
        with TemporaryDirectory() as temp:
            parent = Path(temp)
            pin = "f" * 40
            files = {SOURCE: BODY, D.MANIFEST: D.manifest(pin, {SOURCE: BODY})}
            target = D.publish(parent, pin, files)
            self.assertEqual(target, parent / pin)
            self.assertEqual(D.publish(parent, pin, files), target)
            (target / SOURCE).write_bytes(b"drift\n")
            with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_EXISTING_DRIFT"):
                D.publish(parent, pin, files)
            self.assertEqual((target / SOURCE).read_bytes(), b"drift\n")


if __name__ == "__main__":
    unittest.main()
