import contextlib
from io import StringIO
import os
from pathlib import Path, PurePosixPath
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.semantic_lease_kernel_migration import site_composer as S

DIGEST = "b" * 64


def ref(path, digest=DIGEST):
    return {"path": str(path), "sha256": digest}


class SiteComposer(unittest.TestCase):
    def test_policy_reuses_g3_constraints_and_checks_bound_window(self):
        args = SimpleNamespace(renewal_margin_seconds=7, tick_seconds=5, apply_budget_seconds=30,
                               opens_at=10, closes_at=20, window=("/approved/window.json", DIGEST))
        reads = Mock()
        reads.private.return_value = ref(args.window[0]), b'{"opensAt":10,"closesAt":20}'
        self.assertEqual(S.policy(args, reads), (ref(args.window[0]), {
            "tickSeconds": 5, "renewalMarginSeconds": 7, "applyBudgetSeconds": 30}))
        reads.private.assert_called_once_with(*args.window)
        for key, value, reason in (
            ("renewal_margin_seconds", 6, "G3_TTL"),
            ("tick_seconds", float("nan"), "G3_TTL"),
            ("apply_budget_seconds", 0, "G3_APPLY_BUDGET"),
            ("apply_budget_seconds", 31, "G3_APPLY_BUDGET"),
            ("apply_budget_seconds", True, "G3_APPLY_BUDGET"),
            ("opens_at", 20, "G3_WINDOW_ORDER"),
            ("closes_at", 21, "G3_WINDOW_RECEIPT_MISMATCH"),
        ):
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, reason):
                S.policy(SimpleNamespace(**(vars(args) | {key: value})), reads)

    def claims(self, candidates, input_hashes=None):
        install = PurePosixPath("/fixture/install")
        base = {"schema": "ouf.semantic-provider-r3-upgrade.v1", "versionAfter": 17,
                "authorization": ref("/fixture/head"), "installRoot": str(install),
                "inputHashes": input_hashes if input_hashes is not None else {"/fixture/inputs.json": DIGEST}}
        paths = {PurePosixPath(f"/fixture/claim-{i}/upgrade-claim.json"): S.B.canonical(base | extra)
                 for i, extra in enumerate(candidates)}
        reads = Mock()
        index = {"schema": "ouf.semantic-provider-r3-inputs.v1",
                 "files": dict.fromkeys(S.R3.C.DATA_INPUTS, ref("/fixture/file")),
                 "sources": dict.fromkeys(S.R3.C.SOURCE_INPUTS, ref("/fixture/file"))}
        reads.private.return_value = None, S.B.canonical(index)
        with patch.object(S.B, "private", side_effect=paths.__getitem__), patch.object(S.B, "safe", PurePosixPath):
            return S.select_claim(reads, paths, install, 17, DIGEST)

    def test_selects_current_claim_and_exact_index(self):
        _, index, _ = self.claims([{"versionAfter": 16}, {}])
        self.assertEqual(index, ref("/fixture/inputs.json"))

    def test_missing_and_duplicate_claims_are_held(self):
        for candidates in ([], [{}, {}], [{"authorization": ref("/fixture/head", "c" * 64)}]):
            with self.subTest(candidates=candidates), self.assertRaisesRegex(ValueError, "R3_HEAD_CLAIM_NOT_UNIQUE"):
                self.claims(candidates)

    def test_missing_and_duplicate_indices_are_held(self):
        for hashes in ({"/fixture/not-inputs.json": DIGEST},
                       {"/fixture/inputs.json": DIGEST, "/fixture/other/inputs.json": DIGEST}):
            with self.subTest(hashes=hashes), self.assertRaisesRegex(ValueError, "R3_HEAD_INDEX_NOT_UNIQUE"):
                self.claims([{}], hashes)

    def test_external_binding_is_opaque_and_hash_drift_is_held(self):
        with patch.object(S.B, "safe", PurePosixPath), patch.object(S, "file_hash", return_value=DIGEST) as hashed:
            reads = S.Reads()
            self.assertEqual(reads.file("/fixture/manifest", DIGEST), ref("/fixture/manifest"))
            self.assertEqual(reads.file("/fixture/observer", DIGEST, executable=True), ref("/fixture/observer"))
            hashed.assert_called_with("/fixture/observer", executable=True)
            hashed.return_value = "c" * 64
            with self.assertRaisesRegex(ValueError, "BOUND_FILE_HASH_CHANGED"):
                reads.file("/fixture/foreign", DIGEST)
            with self.assertRaisesRegex(ValueError, "BOUND_FILE_CHANGED"):
                reads.verify()

    def test_cgroups_require_exact_docker_identity_and_live_pid(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            proc, hierarchy = root / "proc", root / "cgroups"
            hierarchy.mkdir()
            (hierarchy / "cgroup.controllers").touch()
            cids = {"adapter": "a" * 64, "southbound": "b" * 64}
            paths, inspect = {}, []
            for pid, (role, cid) in enumerate(cids.items(), 200):
                name = f"docker-{cid}.scope" if role == "adapter" else cid
                leaf = hierarchy / "parent" / name
                leaf.mkdir(parents=True)
                (leaf / "cgroup.events").write_text("populated 1\n")
                (leaf / "cgroup.procs").write_text(f"{pid}\n")
                process = proc / str(pid)
                process.mkdir(parents=True)
                (process / "cgroup").write_text(f"0::/parent/{name}\n")
                paths[role] = (str(pid), str(leaf))
                inspect.append(f"{cid} true {pid}")
            with patch.object(S, "execute", side_effect=inspect), patch.object(S, "directory", lambda path: path), \
                    patch.object(S.B, "safe", PurePosixPath):
                result = S.live_cgroups({}, "local", cids, proc=proc, hierarchy=hierarchy)
            self.assertEqual(result, paths)
            for before, reason in (("x true 200", "R3_CID_NOT_RUNNING"), (inspect[0], "R3_CGROUP_NOT_POPULATED_BY_CID")):
                (Path(paths["adapter"][1]) / "cgroup.events").write_text("populated 0\n")
                with patch.object(S, "execute", return_value=before), patch.object(S, "directory", lambda path: path), \
                        patch.object(S.B, "safe", PurePosixPath), self.assertRaisesRegex(ValueError, reason):
                    S.live_cgroups({}, "local", cids, proc=proc, hierarchy=hierarchy)

    def test_generation_parent_requires_loaded_command_and_writable_scope(self):
        parent = PurePosixPath("/fixture/generations")
        python, dispatcher = ref("/fixture/python"), ref("/fixture/dispatcher")
        pointer = "/fixture/pointer.json"
        argv = f"{python['path']} -I -B {dispatcher['path']} --pointer {pointer} --self-sha256 {DIGEST}"
        props = {"LoadState": "loaded", "NeedDaemonReload": "no", "ProtectSystem": "strict",
                 "ReadWritePaths": str(parent), "ReadOnlyPaths": "", "InaccessiblePaths": "",
                 "RootDirectory": "", "RootImage": "", "ProtectHome": "no",
                 "ExecStart": "{ path=/fixture/python ; argv[]=" + argv + " ; ignore_errors=no ; }"}
        with patch.object(S.os, "access", return_value=True), patch.object(
            S, "covered", side_effect=lambda path, entries: any(
                path.is_relative_to(PurePosixPath(entry)) for entry in entries.split())
        ), patch.object(S, "execute") as execute:
            for change, reason in (({}, None), ({"NeedDaemonReload": "yes"}, "G2_BOOT_GUARD_NOT_SETTLED"),
                                   ({"ExecStart": "{ argv[]=other ; }"}, "LOADED_BOOT_COMMAND_DRIFT"),
                                   ({"ReadWritePaths": ""}, "G2_GENERATION_PARENT_NOT_WRITABLE")):
                data = props | change
                execute.return_value = "\n".join(f"{key}={value}" for key, value in data.items())
                with self.subTest(change=change):
                    if reason is None:
                        self.assertEqual(S.generation_scope({}, parent, python, dispatcher, pointer), data)
                    else:
                        with self.assertRaisesRegex(ValueError, reason):
                            S.generation_scope({}, parent, python, dispatcher, pointer)

    def test_cli_writes_profile_before_site_and_summarizes_the_exact_fingerprint(self):
        output = Path("test-output")
        profile = S.B.canonical({"cohortCgroups": {"adapter": "/adapter", "southbound": "/southbound"},
                                 "reconcileObserver": ref("/fixture/observer")})
        site = {"headSequence": 17, "generationParent": "/fixture/generations",
                "g3Profile": ref(output / "g3-profile.json", S.B.sha(profile))}
        site.update(dict.fromkeys(("currentHead", "upgradeClaim", "baseInputs", "bootReceipt", "volatileResult",
                                   "deliveryManifest", "window", "python", "docker", "systemctl", "unshare"),
                                  ref("/fixture/input")))
        args = SimpleNamespace(output_directory=output, opens_at=10, closes_at=20, tick_seconds=5.,
                               renewal_margin_seconds=7., apply_budget_seconds=30)
        stdout, stderr = StringIO(), StringIO()
        with patch.object(S.sys, "platform", "linux"), patch.object(S.os, "geteuid", lambda: 0, create=True), \
                patch.object(S.os, "getegid", lambda: 0, create=True), patch.object(S.B, "safe", return_value=output), \
                patch.object(S.J, "private_directory"), patch.object(S, "arguments", return_value=args), \
                patch.object(os.path, "lexists", return_value=False), patch.object(S, "publish") as publish, \
                patch.object(S, "compose", return_value=(site, profile)) as compose, \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(S.main(), 0)
            self.assertEqual([call.args for call in publish.call_args_list],
                             [(output / "g3-profile.json", profile), (output / "site.json", S.B.canonical(site))])
            self.assertIn(S.B.sha(S.B.canonical(site)), stdout.getvalue())
            publish.reset_mock()
            compose.side_effect = ValueError("R3_HEAD_CLAIM_NOT_UNIQUE")
            self.assertEqual(S.main(), 1)
            publish.assert_not_called()
            self.assertEqual(stderr.getvalue(), "HELD R3_HEAD_CLAIM_NOT_UNIQUE\n")


if __name__ == "__main__":
    unittest.main()
