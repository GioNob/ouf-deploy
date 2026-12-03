import contextlib
import ctypes
import errno
import hashlib
from io import BytesIO, StringIO
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.semantic_lease_kernel_migration import native
from tools.semantic_lease_kernel_migration import site_composer as S
from tools.semantic_lease_kernel_migration.site_composer import MAX_EXECUTABLE_BYTES, verified_executable

DIGEST = "b" * 64


def ref(path, digest=DIGEST):
    return {"path": str(path), "sha256": digest}


class ExecutableCustody(unittest.TestCase):
    @contextlib.contextmanager
    def metadata(self, path, **changes):
        info = path.stat()
        fields = {key: getattr(info, key) for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")}
        fields.update(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_gid=0, st_nlink=1)
        fields.update(changes)
        metadata = SimpleNamespace(**fields)
        with (patch.object(S.B, "safe", Path), patch.object(S.B, "ancestors"),
              patch.object(os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), create=True),
              patch.object(os, "O_NONBLOCK", getattr(os, "O_NONBLOCK", 0), create=True),
              patch.object(os, "fstat", return_value=metadata), patch.object(Path, "lstat", return_value=metadata)):
            yield

    def test_accepts_vps_sized_executable_and_rejects_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "docker"
            with path.open("wb") as stream:
                stream.write(b"docker fixture\n")
                stream.truncate(47_253_935)
            with path.open("rb") as stream:
                expected = hashlib.file_digest(stream, "sha256").hexdigest()

            with self.metadata(path):
                with verified_executable(ref(path, expected), snapshot=False) as (stream, digest):
                    self.assertFalse(stream.closed)
                    self.assertEqual(digest, expected)
                self.assertTrue(stream.closed)
                self.assertEqual(S.Reads().file(path, expected, executable=True), ref(path, expected))
                for digest in (DIGEST, None):
                    with (self.subTest(digest=digest), self.assertRaisesRegex(ValueError, "BOUND_FILE_HASH_CHANGED"),
                          verified_executable(ref(path, digest), snapshot=False)):
                        self.fail("invalid hash accepted")
                with self.assertRaisesRegex(ValueError, "BOUND_FILE_CUSTODY_REQUIRED"):
                    S.file_hash(path)

    def test_rejects_oversized_and_unsafe_executables_before_hashing(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "docker"
            path.write_bytes(b"fixture")
            for changes in ({"st_size": MAX_EXECUTABLE_BYTES + 1}, {"st_mode": stat.S_IFDIR | 0o755},
                            {"st_mode": stat.S_IFREG | 0o644}, {"st_mode": stat.S_IFREG | 0o775},
                            {"st_mode": stat.S_IFREG | 0o757}, {"st_uid": 1000}, {"st_gid": 1000}, {"st_nlink": 2}):
                with (self.subTest(changes=changes), self.metadata(path, **changes),
                      patch.object(hashlib, "sha256") as hashed,
                      self.assertRaisesRegex(ValueError, "BOUND_FILE_CUSTODY_REQUIRED")):
                    with verified_executable(ref(path)):
                        self.fail("unsafe executable accepted")
                hashed.assert_not_called()

    def test_opens_with_nofollow_and_rejects_symlinks(self):
        path = "/fixture/docker"
        nofollow, nonblock = 0x20000, 0x800
        with (patch.object(S.B, "safe", Path), patch.object(S.B, "ancestors"),
              patch.object(os, "O_NOFOLLOW", nofollow, create=True),
              patch.object(os, "O_NONBLOCK", nonblock, create=True),
              patch.object(os, "open", side_effect=OSError(errno.ELOOP, "symbolic link")) as opened,
              self.assertRaises(OSError) as caught):
            with verified_executable(ref(path)):
                self.fail("symlink accepted")
        self.assertEqual(caught.exception.errno, errno.ELOOP)
        opened.assert_called_once_with(Path(path), os.O_RDONLY | nofollow | nonblock)

    def test_snapshot_contains_hashed_bytes_before_invocation(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "docker"
            original = b"original executable bytes"
            path.write_bytes(original)
            snapshot = BytesIO()
            captured = []
            with (self.metadata(path),
                  patch.object(S, "HASH_CHUNK_BYTES", 8),
                  patch.object(S.os, "fstatvfs", return_value=SimpleNamespace(f_flag=0), create=True),
                  patch.object(S.os, "ST_NOEXEC", 8, create=True),
                  patch.object(S, "executable_snapshot", return_value=contextlib.nullcontext(snapshot)),
                  patch.object(S, "seal_executable", side_effect=lambda file: captured.append(file.getvalue()))):
                with verified_executable(ref(path, S.B.sha(original))) as (binary, _):
                    path.write_bytes(b"modified executable bytes")
                    self.assertIs(binary, snapshot)
                    self.assertEqual(binary.getvalue(), original)
                self.assertEqual(captured, [original])

    def test_composer_and_invocation_share_the_launcher_boundary(self):
        from tools.semantic_lease_kernel_migration import g3_observer_locks as locks

        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "observer"
            for size in (0, 32, 33):
                with self.subTest(size=size):
                    path.write_bytes(b"!" * size)
                    binding = ref(path, S.B.sha(path.read_bytes()))
                    fake_fcntl = SimpleNamespace(fcntl=Mock(), F_ADD_SEALS=0, F_SEAL_WRITE=1,
                                                 F_SEAL_GROW=2, F_SEAL_SHRINK=4, F_SEAL_SEAL=8)
                    with (self.metadata(path), tempfile.TemporaryFile() as staging,
                          patch.dict(sys.modules, {"fcntl": fake_fcntl}),
                          patch.object(locks, "MAX_LAUNCHER_BYTES", 32),
                          patch.object(os, "MFD_CLOEXEC", 1, create=True),
                          patch.object(os, "MFD_ALLOW_SEALING", 2, create=True),
                          patch.object(os, "memfd_create", side_effect=lambda *_: os.dup(staging.fileno()), create=True),
                          patch.object(os, "pread", return_value=b"no interpreter header", create=True),
                          patch.object(os, "fchmod", create=True),
                          patch.object(locks.boot, "executable"),
                          patch.object(locks, "launch", return_value=b"{}") as run):
                        if size == 32:
                            self.assertEqual(S.record_launcher(S.Reads(), path, binding["sha256"]), binding)
                            self.assertEqual(locks.invoke(binding, DIGEST, ()), {})
                            run.assert_called_once()
                        else:
                            with self.assertRaisesRegex(ValueError, "ROOT_EXECUTABLE_REQUIRED"):
                                S.record_launcher(S.Reads(), path, binding["sha256"])
                            with self.assertRaisesRegex(ValueError, "ROOT_EXECUTABLE_REQUIRED"):
                                locks.invoke(binding, DIGEST, ())
                            run.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "requires native Linux root custody")
class NativeExecutableSnapshot(unittest.TestCase):
    def test_large_elf_runs_sealed_bytes_after_an_in_place_edit(self):
        import fcntl

        with tempfile.TemporaryDirectory(dir="/run") as work:
            path = Path(work) / "docker"
            shutil.copyfile("/usr/bin/true", path)
            path.chmod(0o755)
            with path.open("r+b") as stream:
                stream.truncate(47_253_935)
            binding = ref(path, S.file_hash(path, executable=True))
            original_popen = S.subprocess.Popen
            children = []

            def edit_then_exec(*args, **kwargs):
                fd = int(kwargs["executable"].rsplit("/", 1)[-1])
                with self.assertRaises(PermissionError):
                    os.pwrite(fd, b"\0", 0)
                seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
                self.assertEqual(seals & fcntl.F_SEAL_WRITE, fcntl.F_SEAL_WRITE)
                with path.open("r+b") as source:
                    source.write(b"BAD!")
                children.append(original_popen(*args, **kwargs))
                return children[-1]

            with patch.object(S.subprocess, "Popen", side_effect=edit_then_exec):
                with self.assertRaisesRegex(ValueError, "BOUND_FILE_CHANGED"):
                    S.execute_bounded(binding, [])
            self.assertEqual([child.returncode for child in children], [0])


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

    def test_boot_requires_complete_closure_and_rehashes_all_members(self):
        root = PurePosixPath("/fixture/g2")
        pointer, receipt_path, dispatcher = "/fixture/pointer", str(root / "receipt.json"), "/fixture/dispatcher"
        owner_ref, profile_ref = ref(root / "coordinated-configuration.json"), ref(root / "boot-profile.json")
        runner, compiler = "boot-runner-v2.py", "tools/materialize_southbound_kernel_v2.py"
        sources = dict.fromkeys(("tools/materialize_southbound_kernel.py", compiler,
                                 "tools/materialize_southbound_lease_refresh_v2.py"), DIGEST)
        owner = {"kernel": {"generation": 2}, "commonLockFile": "/fixture/common.lock", "nftPath": "/bin/nft",
                 "sourceHashes": sources, "expectedStructureHash": DIGEST}
        profile = {"coordinatedConfiguration": owner_ref["path"], "coordinatedConfigurationHash": DIGEST,
                   "bootGuardFile": str(root / runner), "bootGuardHash": DIGEST, "sourceHashes": sources,
                   "bootConfiguration": str(root / "boot-configuration.json"), "bootConfigurationHash": DIGEST}
        boot = {"kernel": owner["kernel"], "lockFile": owner["commonLockFile"], "nftPath": owner["nftPath"],
                "compilerFile": str(root / "source" / compiler), "compilerHash": DIGEST}
        selected = {"schema": "ouf.semantic-coordinated-boot-pointer.v1", "observerFile": dispatcher,
                    "observerHash": DIGEST, "receiptFile": receipt_path, "receiptHash": DIGEST}
        receipt = {"schema": "ouf.semantic-lease-kernel-generation.v1", "generation": 2, "directory": str(root),
                   "runner": runner, "bootProfile": profile_ref, "bootProfileHash": DIGEST, "configurationHash": DIGEST}
        payload = {"lease": {"ownerConfigurationSha256": DIGEST, "leaseStructureHash": DIGEST,
                             "dnsProfileSha256": DIGEST}}
        closure = dict.fromkeys((runner, "coordinated-configuration.json", "boot-configuration.json", "boot-profile.json",
                                 *("source/" + name for name in sources)), DIGEST)

        def private(path, digest=None):
            data = {pointer: selected, receipt_path: receipt, profile_ref["path"]: profile,
                    owner_ref["path"]: owner, profile["bootConfiguration"]: boot}
            if str(path) == changed:
                raise ValueError("SEALED_FILE_CHANGED")
            if str(path) == dispatcher:
                digest = S.B.sha(Path(S.B.__file__).read_bytes())
            return ref(path, digest or DIGEST), S.B.canonical(data.get(str(path), {}))

        changed = None
        reads = Mock()
        reads.private.side_effect = private
        with patch.object(S.B, "safe", PurePosixPath), patch.object(S, "directory", PurePosixPath), \
                patch.object(S.J, "require_open"), patch.object(S.os.path, "lexists", return_value=False):
            with self.assertRaisesRegex(ValueError, "G2_BOOT_CLOSURE_REQUIRED"):
                S.boot(reads, pointer, payload)
            receipt["closure"] = {key: value for key, value in closure.items() if key != runner}
            with self.assertRaisesRegex(ValueError, "G2_BOOT_CLOSURE_REQUIRED"):
                S.boot(reads, pointer, payload)
            receipt["closure"] = closure
            S.boot(reads, pointer, payload)
            changed = str(root / "source" / compiler)
            with self.assertRaisesRegex(ValueError, "SEALED_FILE_CHANGED"):
                S.boot(reads, pointer, payload)

    def test_composition_keeps_ordered_locks_through_both_publications(self):
        install, pointer, common, output = map(PurePosixPath, ("/install", "/pointer", "/lock", "/output"))
        args = SimpleNamespace(install_root=install, boot_pointer=pointer)
        cids = {"adapter": "b" * 64, "southbound": "a" * 64}
        payload = {"roles": {role: {"containerId": cid} for role, cid in cids.items()}}
        order = [install / "registry" / cid / "operation.lock" for cid in sorted(cids.values())]
        order += [install / "authorization", common]
        held = []
        blocked = None

        @contextlib.contextmanager
        def lock(path):
            if path == blocked:
                raise BlockingIOError
            held.append(path)
            try:
                yield
            finally:
                self.assertEqual(held.pop(), path)

        def publish(path, fd, files):
            self.assertEqual((path, fd), (output, 81))
            self.assertEqual(held, order)
            self.assertEqual(files, (("g3-profile.json", b"{}"), ("site.json", b"{}")))

        pointer_ref = ref(pointer)
        with patch.object(S, "directory", PurePosixPath), patch.object(S.B, "safe", PurePosixPath), \
                patch.object(S, "head_candidate", return_value=(ref("/head"), payload)), \
                patch.object(S, "boot", return_value=({"bootPointer": pointer_ref}, output, common)), \
                patch.object(S.Reads, "private", return_value=(pointer_ref, b"{}")), \
                patch.object(S.B, "lock", side_effect=lock), patch.object(S.B, "directory_lock", side_effect=lock), \
                patch.object(S, "collect", return_value=({}, b"{}")) as collect, \
                patch.object(S, "publish", side_effect=publish) as publication:
            for blocked in order:
                with self.subTest(blocked=blocked), self.assertRaisesRegex(ValueError, "COMPOSE_SOURCE_BUSY"):
                    S.compose(args, output, 81)
                self.assertEqual(held, [])
            collect.assert_not_called()
            publication.assert_not_called()
            blocked = None
            self.assertEqual(S.compose(args, output, 81), ({}, b"{}"))
            publication.assert_called_once()
            self.assertEqual(held, [])

    def test_generation_parent_requires_loaded_command_and_writable_scope(self):
        parent = PurePosixPath("/etc/ouf/lease-kernel-generations")
        python, dispatcher = ref("/fixture/python"), ref("/fixture/dispatcher")
        pointer = "/fixture/pointer.json"
        argv = f"{python['path']} -I -B {dispatcher['path']} --pointer {pointer} --self-sha256 {DIGEST}"
        props = {"LoadState": "loaded", "NeedDaemonReload": "no", "ProtectSystem": "strict",
                 "ReadWritePaths": str(parent), "ReadOnlyPaths": "", "InaccessiblePaths": "",
                 "RootDirectory": "", "RootImage": "", "ProtectHome": "no",
                 "User": "", "Group": "", "PrivateUsers": "no", "ProtectControlGroups": "no",
                 "TemporaryFileSystem": "", "BindPaths": "", "BindReadOnlyPaths": "", "MountImages": "",
                 "ExtensionImages": "", "ExtensionDirectories": ""}
        command = "{ path=/fixture/python ; argv[]=" + argv + " ; ignore_errors=no ; }"
        drifted = "{ path=/usr/bin/true ; argv[]=/usr/bin/true ; ignore_errors=no ; }"
        guard = props | {"ExecStart": command}
        docker = props | {"ProtectSystem": "no", "ReadWritePaths": "", "ExecStartPre": command}
        with patch.object(S.B, "Path", PurePosixPath), patch.object(S, "Path", PurePosixPath), \
                patch.object(native, "Path", PurePosixPath), \
                patch.object(S, "CGROUP", PurePosixPath("/sys/fs/cgroup")), \
                patch.object(S.os, "access", return_value=True) as host_access, \
                patch.object(S.os, "statvfs", create=True) as statvfs, \
                patch.object(S.os, "ST_RDONLY", 1, create=True), patch.object(S, "execute") as execute:
            for unit, change, reason in (
                ("guard", {}, None),
                ("guard", {"NeedDaemonReload": "yes"}, "G2_BOOT_GUARD_NOT_SETTLED"),
                ("guard", {"ExecStart": "{ argv[]=other ; }"}, "LOADED_BOOT_COMMAND_DRIFT"),
                ("guard", {"ReadWritePaths": ""}, "G2_GENERATION_PARENT_NOT_WRITABLE"),
                ("guard", {"ReadWritePaths": "/"}, "G2_GENERATION_PARENT_NOT_WRITABLE"),
                ("docker", {"ExecStartPre": ""}, "LOADED_BOOT_COMMAND_DRIFT"),
                ("docker", {"ExecStartPre": drifted}, "LOADED_BOOT_COMMAND_DRIFT"),
                ("docker", {"ExecStartPre": command.replace("ignore_errors=no", "ignore_errors=yes")},
                 "LOADED_BOOT_COMMAND_DRIFT"),
                ("docker", {"ProtectControlGroups": "yes"}, None),
                ("docker", {"ProtectSystem": "yes"}, None),
                ("docker", {"ProtectSystem": "full"}, "G2_GENERATION_PARENT_NOT_WRITABLE"),
                ("docker", {"ProtectSystem": "full", "ReadWritePaths": "/etc"},
                 "G2_GENERATION_PARENT_NOT_WRITABLE"),
                ("docker", {"ProtectSystem": "full", "ReadWritePaths": "/etc/ouf"}, None),
                ("docker", {"ProtectSystem": "full", "ReadWritePaths": str(parent)}, None),
                ("docker", {"ProtectSystem": "full", "ReadWritePaths": str(parent / "child")},
                 "G2_GENERATION_PARENT_NOT_WRITABLE"),
                ("docker", {"ProtectSystem": "full", "ReadWritePaths": "-/etc/ouf"}, None),
                ("docker", {"ProtectSystem": "strict"}, "G2_GENERATION_PARENT_NOT_WRITABLE"),
                ("docker", {"ProtectControlGroups": "private"}, "G2_HOST_CGROUP_HIERARCHY_HIDDEN"),
                ("guard", {"InaccessiblePaths": "/sys/fs/cgroup/system.slice"}, "G2_HOST_CGROUP_HIERARCHY_HIDDEN"),
                ("docker", {"TemporaryFileSystem": "/sys:ro"}, "G2_HOST_CGROUP_HIERARCHY_HIDDEN"),
                ("docker", {"BindReadOnlyPaths": "/alternate:/sys/fs/cgroup:rbind"}, "G2_HOST_CGROUP_HIERARCHY_HIDDEN"),
            ):
                scope = {"guard": guard, "docker": docker}
                statvfs.return_value = SimpleNamespace(f_flag=0)
                scope[unit] = scope[unit] | change
                execute.side_effect = ["\n".join(f"{key}={value}" for key, value in row.items()) for row in scope.values()]
                with self.subTest(unit=unit, change=change):
                    if reason is None:
                        self.assertEqual(S.generation_scope({}, parent, python, dispatcher, pointer), scope)
                    else:
                        with self.assertRaisesRegex(ValueError, reason):
                            S.generation_scope({}, parent, python, dispatcher, pointer)
            statvfs.return_value = SimpleNamespace(f_flag=1)
            execute.side_effect = ["\n".join(f"{key}={value}" for key, value in row.items())
                                   for row in (guard, docker)]
            with self.assertRaisesRegex(ValueError, "G2_GENERATION_PARENT_NOT_WRITABLE"):
                S.generation_scope({}, parent, python, dispatcher, pointer)
            host_access.assert_not_called()

    def test_execute_uses_verified_descriptor_and_timeout(self):
        stream = Mock()
        stream.fileno.return_value = 81
        binary = ref("/fixture/docker")
        with patch.object(S, "verified_executable", return_value=contextlib.nullcontext((stream, DIGEST))) as verify, \
                patch.object(S.subprocess, "check_output", return_value=b"ok") as execute:
            self.assertEqual(S.execute(binary, ["inspect"]), "ok")
            verify.assert_called_once_with(binary)
            self.assertEqual(execute.call_args.args, ([binary["path"], "inspect"],))
            self.assertEqual(execute.call_args.kwargs.get("executable"), "/proc/self/fd/81")
            self.assertEqual(execute.call_args.kwargs.get("pass_fds"), (81,))
            self.assertEqual(execute.call_args.kwargs["timeout"], 15)

    def test_observer_command_passes_verified_descriptor_and_output_budget(self):
        executable = ref("/fixture/docker")
        stream = Mock()
        stream.fileno.return_value = 81

        with (patch.object(S, "verified_executable", return_value=contextlib.nullcontext((stream, DIGEST))) as verify,
              patch.object(S, "capture_bounded", return_value=b"output") as execute):
            self.assertEqual(S.execute_bounded(executable, ["inspect"], timeout=10, limit=6), b"output")
            verify.assert_called_once_with(executable)
            execute.assert_called_once_with(["/fixture/docker", "inspect"], 81, (), S.ENV,
                                            timeout=10, limit=6, reason="BOUNDED_COMMAND_FAILED")

    def test_publication_links_and_cleans_up_only_through_the_pinned_directory(self):
        output = Path("output")
        stream = Mock()
        stats = Mock()
        with patch.object(S, "confirm_output", side_effect=[None, ValueError("COMPOSE_OUTPUT_DIRECTORY_CHANGED")]), \
                patch.object(S.os, "O_NOFOLLOW", 0, create=True), \
                patch.object(S.os, "O_TMPFILE", 0o20200000, create=True), \
                patch.object(S.os, "open", return_value=93) as opened, \
                patch.object(S.os, "fdopen", return_value=contextlib.nullcontext(stream)), \
                patch.object(S.os, "fchmod", create=True), patch.object(S.os, "fsync"), \
                patch.object(S.os, "fstat", return_value=stats), \
                patch.object(S.os, "stat", return_value=stats), patch.object(S.os.path, "samestat", return_value=True), \
                patch.object(S.os, "link") as named_link, patch.object(S.os, "unlink") as unlink, \
                patch.object(ctypes, "CDLL") as libc:
            libc.return_value.linkat.return_value = 0
            with self.assertRaisesRegex(ValueError, "COMPOSE_OUTPUT_DIRECTORY_CHANGED"):
                S.publish(output, 81, (("g3-profile.json", b"{}"), ("site.json", b"{}")))
            named_link.assert_not_called()
            opened.assert_called_once_with(".", os.O_WRONLY | os.O_TMPFILE, 0o600, dir_fd=81)
            libc.return_value.linkat.assert_called_once_with(93, b"", 81, b"g3-profile.json", 0x1000)
            unlink.assert_called_once_with("g3-profile.json", dir_fd=81)

    def test_cli_summarizes_the_exact_fingerprint_after_composition(self):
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
                patch.object(S, "output_directory", return_value=contextlib.nullcontext(81)), \
                patch.object(S, "arguments", return_value=args), \
                patch.object(S, "compose", return_value=(site, profile)) as compose, \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(S.main(), 0)
            compose.assert_called_once_with(args, output, 81)
            self.assertIn(S.B.sha(S.B.canonical(site)), stdout.getvalue())
            compose.side_effect = ValueError("R3_HEAD_CLAIM_NOT_UNIQUE")
            self.assertEqual(S.main(), 1)
            self.assertEqual(stderr.getvalue(), "HELD R3_HEAD_CLAIM_NOT_UNIQUE\n")


if __name__ == "__main__":
    unittest.main()
