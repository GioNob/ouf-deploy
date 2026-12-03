"""The VPS source delivery uses the approved commit and has an isolated closure."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "ops/vps/r3-g3-delivery.py"
SPEC = importlib.util.spec_from_file_location("r3_g3_delivery", TOOL)
D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)
SOURCE = "scripts/example.py"
BODY = b"print('hello')\n"
OUTSIDE = "notes.txt"
OUTSIDE_BODY = b"reference\n"
BASH = shutil.which("bash")
ENTRIES = (
    "compose-semantic-lease-kernel-g3", "g3-window", "issue-semantic-provider-operation-authorization",
    "observe-semantic-lease-kernel-g3",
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
            b"blob\nmark :2\ndata %d\n" % len(OUTSIDE_BODY) + OUTSIDE_BODY + b"\n"
            b"commit refs/heads/delivery-fixture\ncommitter Fixture <fixture@example.invalid> 1 +0000\n"
            b"data 7\nfixture\nM " + mode.encode("ascii") + b" :1 " + SOURCE.encode("ascii") + b"\n"
            b"M 100644 :2 " + OUTSIDE.encode("ascii") + b"\ndone\n"))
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
        path = self.repo / OUTSIDE
        path.write_bytes(OUTSIDE_BODY + b"modified\n")
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_DIRTY"):
            D.pinned_sources(self.repo, pin, [SOURCE])
        path.write_bytes(OUTSIDE_BODY)
        (self.repo / "untracked.txt").touch()
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_DIRTY"):
            D.pinned_sources(self.repo, pin, [SOURCE])
        (self.repo / "untracked.txt").unlink()
        new_object = self.git("hash-object", "-w", "--stdin", data=b"# staged\n").decode("ascii").strip()
        self.git("update-index", "--cacheinfo", f"100644,{new_object},{OUTSIDE}")
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_DIRTY"):
            D.pinned_sources(self.repo, pin, [SOURCE])

    def test_hidden_index_flags_outside_manifest_are_rejected_even_without_edits(self):
        pin = self.fixture()
        path = self.repo / OUTSIDE
        for flag, tag in (("assume-unchanged", b"h"), ("skip-worktree", b"S")):
            self.git("update-index", f"--{flag}", OUTSIDE)
            for content in (OUTSIDE_BODY, b"concealed\n"):
                with self.subTest(flag=flag, content=content):
                    path.write_bytes(content)
                    indexed = tag + b" " + OUTSIDE.encode("ascii") + b"\n"
                    self.assertEqual(self.git("ls-files", "-v", "--", OUTSIDE), indexed)
                    self.assertFalse(self.git("status", "--porcelain"))
                    with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_DIRTY"):
                        D.pinned_sources(self.repo, pin, [SOURCE])
                    self.assertEqual(self.git("ls-files", "-v", "--", OUTSIDE), indexed)
            path.write_bytes(OUTSIDE_BODY)
            self.git("update-index", f"--no-{flag}", OUTSIDE)
        self.assertEqual(D.pinned_sources(self.repo, pin, [SOURCE]), {SOURCE: BODY})

    def test_status_clean_worktree_bytes_outside_manifest_are_checked(self):
        self.git("config", "core.autocrlf", "true")
        (self.repo / ".git/info/attributes").write_bytes(b"scripts/example.py text eol=lf\n")
        pin = self.fixture()
        self.assertIn(b"\r\n", (self.repo / OUTSIDE).read_bytes())
        self.assertFalse(self.git("status", "--porcelain"))
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_DIRTY"):
            D.pinned_sources(self.repo, pin, [SOURCE])

    @unittest.skipUnless(os.name == "posix", "Git executable bit requires POSIX modes")
    def test_status_clean_worktree_mode_outside_manifest_is_checked(self):
        pin = self.fixture()
        path = self.repo / OUTSIDE
        self.git("config", "core.filemode", "false")
        path.chmod(0o755)
        self.assertFalse(self.git("status", "--porcelain"))
        with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_DIRTY"):
            D.pinned_sources(self.repo, pin, [SOURCE])

    def test_repo_path_rejects_symlink_root_and_ancestors(self):
        links = Path(self.enterContext(TemporaryDirectory())).resolve()
        root_link = links / "root"
        parent_link = links / "parent"
        try:
            root_link.symlink_to(self.repo, target_is_directory=True)
            parent_link.symlink_to(self.repo.parent, target_is_directory=True)
        except OSError as exc:
            if os.name == "nt" and exc.winerror == 1314:
                self.skipTest("Windows process cannot create symbolic links")
            raise
        self.assertEqual(D.checkout_root(self.repo), self.repo)
        nested_link = parent_link / self.repo.name
        for path in (root_link, nested_link, nested_link / ".." / self.repo.name):
            with self.subTest(path=path):
                self.assertEqual(path.resolve(strict=True), self.repo)
                with self.assertRaisesRegex(ValueError, "R3_G3_DELIVERY_CHECKOUT_ROOT"):
                    D.checkout_root(path)

    def test_cli_rejects_repo_symlink_components_before_resolving(self):
        nested = self.repo / "checkout"
        nested.mkdir()
        lstat = Path.lstat
        root_os = SimpleNamespace(name="posix", geteuid=lambda: 0, umask=lambda mode: None)
        for component in (self.repo, nested):
            def mark_link(path):
                return SimpleNamespace(st_mode=stat.S_IFLNK) if path == component else lstat(path)

            with (
                self.subTest(component=component),
                patch.object(Path, "lstat", mark_link),
                patch.object(Path, "resolve", side_effect=AssertionError("premature resolution")),
                patch.object(D, "os", root_os),
                patch.object(D, "protected_directory"),
                patch("sys.stderr", new_callable=io.StringIO) as stderr,
                self.assertRaises(SystemExit) as failure,
            ):
                D.main(["--repo", str(nested), "--commit", "f" * 40, "--destination", str(self.repo)])
            self.assertEqual(failure.exception.code, 1)
            self.assertEqual(stderr.getvalue(), "R3_G3_DELIVERY_CHECKOUT_ROOT\n")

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

    @unittest.skipUnless(BASH, "Documented block requires Bash")
    def test_documented_block_02_reads_json_and_rejects_drift(self):
        contract = (ROOT / "docs/OUF_SEMANTIC_LEASE_KERNEL_G3.md").read_text(encoding="utf-8")
        section = contract.split("### Blocco 02 · Verifica della consegna", 1)[1]
        snippet = section.split("```bash\n", 1)[1].split("\n```", 1)[0]
        status = json.loads((ROOT / "releases/storage-functional-status-20261107.json").read_bytes())
        pin = status["leaseKernelTask63o"]["sourcePin"]
        scratch = Path(self.enterContext(TemporaryDirectory())).resolve()
        tree = scratch / pin
        source = tree / SOURCE
        source.parent.mkdir(parents=True)
        source.write_bytes(BODY)
        manifest = tree / D.MANIFEST
        raw = D.manifest(pin, {SOURCE: BODY})
        manifest.write_bytes(raw)
        binding_fixture = r"""
b() {
  [[ "$1" == "$M" && "$2" == .deliveryManifest ]] || return 1
  local digest
  digest=$(sha256sum < "$D/delivery-manifest.json") || return 1
  [[ "${digest%% *}" == "$APPROVED_SHA256" ]] || return 1
  printf '%s\n' "$D/delivery-manifest.json"
}
"""
        env = {**os.environ, "D": tree.as_posix(), "M": "site.json", "PY": Path(sys.executable).as_posix()}

        def verify(approved):
            return subprocess.run([BASH, "--noprofile", "--norc", "-s"],
                                  input=(binding_fixture + snippet + "\n").encode("utf-8"),
                                  env={**env, "APPROVED_SHA256": D.sha256(approved)},
                                  capture_output=True, timeout=15)

        result = verify(raw)
        self.assertEqual(result.returncode, 0, (result.stderr + result.stdout).decode(errors="replace"))
        source.write_bytes(b"drift\n")
        result = verify(raw)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Digest di consegna inatteso", result.stderr)
        source.write_bytes(BODY)
        wrong_commit = D.manifest("f" * 40, {SOURCE: BODY})
        manifest.write_bytes(wrong_commit)
        self.assertNotEqual(verify(raw).returncode, 0)
        result = verify(wrong_commit)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"schema o pin inatteso", result.stderr)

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
import sys, types
sys.path.insert(0, ".")
from tools.semantic_provider_r3 import compose, install_common, volatile_restore
from tools.semantic_lease_kernel_migration.native_g3 import NativeG3
paths = compose.transition_inputs(compose.DATA_INPUTS_V25)[1]
assert all(Path(p).is_file() for p in paths)
assert callable(volatile_restore.historical().V1.main)
if sys.platform == "win32":
    sys.modules["fcntl"] = types.ModuleType("fcntl")
assert callable(install_common.native_switch().custody)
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
