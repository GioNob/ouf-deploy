"""DEP-58LF: execute both releases against the same MCP archive, profile and Engine."""
import ast
import builtins
import copy
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from http.client import HTTPConnection
import importlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from textwrap import dedent
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
import zipfile

import test_module_release as fixture
import test_module_release_mcp as mcp
import test_privileged_executor_install as installer_fixture
from test_module_release_config_delta import executor_with_busy_lock
import mandate
import module_operation
from tools.module_release import frame, operation, recovery, return_operation


# Tip of origin/release/d091-t2-deploy at DN-L1-5. Keep the oracle fixed after merge.
REFERENCE = "6ae7001aee5a845b774f3a6b9d82174aa202ba45"
# Keep the interrupted-restore and last-claim fault matrix pinned to its original oracle.
FAULT_REFERENCE = "66e49380f98f0d91d7ba23246c3d85837f6e7c37"
# The integrated main parent defines the T2 delta. The merge pins its source locations.
INTEGRATED_REFERENCE = "81c2e261c7c88e2a358920a98514f3ab614d3905"
T2_SOURCE_REFERENCE = "119a2f31d390f37b37bfa25629ce0ba57ec9ccf4"
# PR #251 (63s) approved in-place changes to these g3 controllers after T2.
# Use their merged blobs as the line baseline for subsequent edits.
G3_DRIVER_SOURCE_REFERENCE = "4686a06828915b99b38640927be4fc52e18aaf19"
G3_DRIVER_SOURCE_PATHS = frozenset({
    "tools/semantic_lease_kernel_migration/cli.py",
    "tools/semantic_lease_kernel_migration/native.py",
    "tools/semantic_lease_kernel_migration/native_g3.py",
    "tools/semantic_lease_kernel_migration/transition_g3.py",
    "tools/semantic_provider_r3/upgrade.py",
})
# Semantic T2 deliberately changed these source locations for the noninteractive
# installer, recovery pipeline and v41/v42 books. Keep each new baseline fixed.
SEMANTIC_T2_SOURCE_REFERENCES = {
    "scripts/install-ouf-a2.py": "3ab58f7a508ee29616ef301a3a4818733d84487d",
    "tools/privileged_executor/pipeline.py": "febeeebc642971745fea5f5be6b38257dc0abb51",
    "tools/privileged_executor/runbooks.py": "a53bb82526c4c99b78db5fa15584e8ac0a7e1eaf",
}
# The renewal book and mandate were composed with Semantic T2 in the merge.
CERT_RENEWAL_SOURCE_REFERENCES = {
    "scripts/install-ouf-a2.py": "e77867e8cebcd75f74734fd6c463ac417a1f1203",
    "tools/privileged_executor/host-register.json": "979def51184977752f1ad50a45b02348cb16c300",
    "tools/privileged_executor/mandate.py": "e77867e8cebcd75f74734fd6c463ac417a1f1203",
}
# Reviewed sprint-03 night changes (PR #288 A5 capture, PR #289 governed restart).
NIGHT_0607_SOURCE_REFERENCES = {
    "scripts/reboot-receipt.py": "d6d8efc8a81794ce7edc2dd87d96a53342ee7195",
    "tools/capture/host.py": "7cc6711eecdfcaceda946fe0cd4dcdcc73283404",
    "tools/platform_restart/controller.py": "d6d8efc8a81794ce7edc2dd87d96a53342ee7195",
    "tools/platform_restart/docker.py": "d6d8efc8a81794ce7edc2dd87d96a53342ee7195",
}
# 07/12: semantic_t2_base reads successorImage.migrations from the archived plan (preflight finding).
MORNING_0712_SOURCE_REFERENCES = {
    "tools/privileged_executor/pipeline.py": "c2990faf73c33ed2972c71dbdd6d2481030cc355",
}


# Deploy #312 (review-312, giri 1-4) approved in-place changes to the D-104
# receiver tools. Use the reviewed blobs as the line baseline for later edits.
M8_D104_SOURCE_REFERENCES = {
    "tools/analysis_mandate_deploy/approval.py": "7a04b9917daf1b2976d805597ea13c3363de37ff",
    "tools/analysis_mandate_deploy/firewall.py": "7a04b9917daf1b2976d805597ea13c3363de37ff",
    "tools/analysis_mandate_deploy/profile.py": "7a04b9917daf1b2976d805597ea13c3363de37ff",
}


# D-129 APISIX runtime key adds closed A2 policy branches and extends
# the Gateway dispatch. Bind those hunks to the task's main base.
APISIX_KEY_SOURCE_REFERENCE = "739cb7485ce50bf804de967a9fbee4e0b370203c"
APISIX_KEY_SOURCE_HUNKS = {
    "scripts/install-ouf-a2.py": {(23, 0, 1)},
    "scripts/ouf-a2-executor": {(23, 1, 1), (34, 2, 2)},
    "tools/privileged_executor/gateway_policy.py": {(9, 0, 4), (15, 0, 8), (22, 0, 3)},
}


# Sprint 04 task 08 changed bootstrap and the A2 mandate in place. Pin the
# complete sources, including the earlier D-129 branches in mandate.py.
RUNNER_SOURCE_REFERENCE = "216833295763a4e810edc6e41e458181e42941fc"
RUNNER_SOURCE_PATHS = frozenset({
    "scripts/bootstrap-runner.sh",
    "tools/privileged_executor/mandate.py",
})


# Sprint 04 task 09 changed the A2 installer and executor in place (operation
# promotion, review-gpt-09/-c). Pin the complete reviewed sources.
INSTALLER_09_SOURCE_REFERENCE = "52c37abbec18bed18bed73401637f9e6332cdc8b"
INSTALLER_09_SOURCE_PATHS = frozenset({
    "scripts/install-ouf-a2.py",
    "scripts/ouf-a2-executor",
})

# D-136 (task-53, PR #322) parametrised the T2 return retirement in the
# installer and the activation preflight. Its reviewed blobs are the new baseline.
D136_SOURCE_REFERENCE = "f9e8fed69577bfe5755c24a5b88617b20ac682a3"
D136_SOURCE_PATHS = frozenset({
    "scripts/install-ouf-a2.py",
    "tools/activation_preflight/installation.py",
})


# Reviewed sources of the D-107 port. Retain the protected lines after
# re-numbering the books and composing the adapter profile.
D107_SOURCE_REFERENCES = {
    "scripts/install-ouf-a2.py": "add6ff530e4b3d9fd482bba1cd592455b4e85d40",
    "tools/privileged_executor/pipeline.py": "add6ff530e4b3d9fd482bba1cd592455b4e85d40",
    "tools/privileged_executor/runbooks.py": "add6ff530e4b3d9fd482bba1cd592455b4e85d40",
    "tools/semantic_provider_routes/quota_b1.py": "70a2abde629518b34ec667424ac548fbfeb6371e",
    "tools/semantic_provider_routes/quota_migration.py": "70a2abde629518b34ec667424ac548fbfeb6371e",
}


# Fixed pre-review locations after tasks 77a and 77b. Keep both release oracles unchanged.
D139_SOURCE_REFERENCE = "15365bb6a7fc3f9420d1f05981030f8ef609acf1"
D139_SOURCE_PATHS = frozenset({
    "scripts/install-ouf-a2.py",
    "tools/privileged_executor/host-register.json",
    "tools/privileged_executor/pipeline.py",
    "tools/privileged_executor/semantic.py",
})


# Joint A2 reinstallation (2026-12-14): tasks 09 and 77 both edited the installer
# and the pipeline. The reviewed combination (review-gpt-a2int-v) supersedes the
# two separate baselines for these files. Task 88 (row-model ENV guard, reviewed
# in review-gpt-88 and its fix) moves the reference to its own commit.
A2_JOINT_SOURCE_REFERENCE = "bb24fdbabf14b3bade17794bb2df851a4a825ff4"
A2_JOINT_SOURCE_PATHS = frozenset({
    "scripts/install-ouf-a2.py",
    "tools/privileged_executor/pipeline.py",
})

# D-144, task 91 (review-gpt-91 … 91-y APPROVATO): drain from SQL and the #88 digest
# calculator move the reviewed baseline of these files to the approved head.
D144_SOURCE_REFERENCE = "36fb31d0baf3a1841d0ac562893264c055d43caa"
D144_SOURCE_PATHS = frozenset({
    "tools/privileged_executor/pipeline.py",
    "tools/semantic_application_cutover/gated_creation_plan.py",
})

# Installer chain (sprint-04): combination of tasks 10-15 with task 13 (A2 integration)
# moves the baseline of the A2 installer entry point (operation dispatch).
INSTALLER_CHAIN_SOURCE_REFERENCE = "8b805a3b35fd5a21b910114e0c5bc483a7013e7d"
INSTALLER_CHAIN_SOURCE_PATHS = frozenset({"scripts/install-ouf-a2.py"})


def installer_plan(root, profile, fail_read=0):
    # Supply private, root-owned metadata for the temporary profile on unprivileged hosts.
    launcher = dedent("""\
        import errno, os, runpy, sys
        from pathlib import Path

        profile, fail_read = sys.argv[1], int(sys.argv[2])
        original_stat, original_read = Path.stat, Path.read_bytes
        def private_stat(path, *args, **kwargs):
            s = original_stat(path, *args, **kwargs)
            return os.stat_result((s.st_mode & ~0o077, *s[1:4], 0, *s[5:]))

        reads = 0
        def read(path):
            global reads
            reads += 1
            if reads == fail_read:
                raise OSError(errno.EIO, "simulated read failure")
            return original_read(path)

        os.geteuid = lambda: 0
        Path.stat, Path.read_bytes = private_stat, read
        sys.argv = ["scripts/install-ouf-a2.py", "plan", profile]
        runpy.run_path(sys.argv[0], run_name="__main__")
        """)
    return subprocess.run([sys.executable, "-I", "-B", "-c", launcher, str(profile), str(fail_read)],
                          cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=15)


class Trace:
    """Capture calls at the Docker adapter boundary, before the Engine changes state."""
    def __init__(self, engine, docker, *, create_id=fixture.NEW):
        self.create_id = create_id
        self.engine = engine
        self.docker = docker
        self.calls = []
        self.creates = []

    def create(self, name, body):
        # Exercise this version's Docker.create and Docker.api up to the socket boundary.
        response = Mock(status=201)
        response.read.return_value = json.dumps({"Id": self.create_id}).encode()
        with patch.object(HTTPConnection, "request") as send, patch.object(HTTPConnection, "getresponse",
                                                                         return_value=response):
            cid = self.docker.create(name, body)
        method, path, payload, headers = send.call_args.args
        self.creates.append(payload)
        self.calls.append(json.dumps([method, path, headers, payload.hex()]).encode())
        self.engine.create(name, json.loads(payload))
        return cid

    def __getattr__(self, name):
        method = getattr(self.engine, name)
        if not callable(method):
            return method

        def call(*args, **kwargs):
            if name == "load":
                archive, package = args
                offset = archive.tell()
                recorded = [archive.read().hex(), package]
                archive.seek(offset)
            else:
                recorded = args
            self.calls.append(json.dumps([name, recorded, kwargs]).encode())
            return method(*args, **kwargs)
        return call


class ProcessFiles:
    """Back the Docker adapter's procfs and dir_fd reads with ordinary fixture files."""
    O_PATH = getattr(os, "O_PATH", 0)
    O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
    O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
    O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

    def __init__(self, directory, profile):
        self.directory = directory
        self.command = profile["gate"]["command"]
        self.executable = profile["gate"].get("executable", self.command[0])
        self.directories = {}
        self.root = directory / "root"
        (self.root / "bin").mkdir(parents=True)
        shell = self.root / "bin/sh"
        shell.touch()
        for state in ("gated", "running"):
            proc = directory / state
            proc.mkdir()
            (proc / "exe").hardlink_to(shell)
            (proc / "status").write_text("SigCgt: 00000200\n")
            argv = fixture.ENTRY + self.command if state == "gated" else self.command
            (proc / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in argv) + b"\0")

    def __getattr__(self, name):
        return getattr(os, name)

    def proc_path(self, *args):
        if args[0] == "/proc":
            return self.directory / self.state
        return Path(*args)

    def readlink(self, path):
        assert Path(path).name == "exe"
        return self.executable

    def open(self, name, flags, *, dir_fd=None):
        path = self.directories[dir_fd] / name if dir_fd in self.directories else Path(name)
        if path.name == "root":
            path = self.root
        if os.name == "posix":
            return os.open(path if dir_fd is None else name, flags, **({"dir_fd": dir_fd} if dir_fd is not None else {}))
        # Windows cannot open directories as file descriptors. Give them a real
        # descriptor and keep their path for relative opens and inode checks.
        if path.is_dir():
            fd = os.open(self.directory / "descriptor", os.O_RDONLY)
            self.directories[fd] = path
            return fd
        return os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))

    def fstat(self, fd):
        return self.directories[fd].stat() if fd in self.directories else os.fstat(fd)

    def close(self, fd):
        self.directories.pop(fd, None)
        os.close(fd)


class NoDeltaParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        reference = cls.load_reference(REFERENCE, "dep58lf_reference")
        cls.reference_root = reference.root
        cls.reference_store = reference.store
        cls.reference_executor = reference.executor
        cls.reference_mandate = reference.mandate
        cls.reference = reference.modules
        cls.integrated = cls.load_reference(FAULT_REFERENCE, "dep58lf_integrated")

    @classmethod
    def load_reference(cls, revision, namespace):
        tmp = cls.enterClassContext(tempfile.TemporaryDirectory())
        try:
            archive = subprocess.check_output(["git", "archive", "--format=zip", revision, "tools/module_release",
                                               "scripts/ouf-a2-executor", "scripts/install-ouf-a2.py",
                                               ".github/scripts/module-release.py", ".github/scripts/release_review.py",
                                               "tools/privileged_executor/mandate.py", "tools/privileged_executor/store.py",
                                               "tools/privileged_executor/module_operation.py",
                                               "tools/privileged_executor/module_receipt.py"],
                                              cwd=fixture.ROOT, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError:
            if revision != REFERENCE or "CI" in os.environ:
                raise
            shallow = subprocess.check_output(["git", "rev-parse", "--is-shallow-repository"], cwd=fixture.ROOT)
            if shallow.strip() == b"true" and subprocess.run(
                    ["git", "cat-file", "-e", revision], cwd=fixture.ROOT, stderr=subprocess.DEVNULL).returncode:
                raise unittest.SkipTest(f"Shallow checkout lacks reference release {revision}") from None
            raise
        root = Path(tmp) / namespace
        with zipfile.ZipFile(io.BytesIO(archive)) as source:
            source.extractall(root)
        cls.enterClassContext(patch.object(sys, "path", [tmp, *sys.path]))
        reference_package = importlib.import_module(namespace + ".tools.module_release")
        contract, operation, recovery, retention, return_operation = (
            importlib.import_module(f"{reference_package.__name__}.{name}")
            for name in ("contract", "operation", "recovery", "retention", "return_operation"))
        executor = namespace + ".tools.privileged_executor"
        reference_mandate = importlib.import_module(executor + ".mandate")
        # The installed executor uses absolute imports from its private lib directory.
        with patch.dict(sys.modules, {"module_release": reference_package, "module_release.contract": contract,
                                      "module_release.retention": retention, "mandate": reference_mandate}):
            reference_store = importlib.import_module(executor + ".store")
            with patch.dict(sys.modules, {"store": reference_store}):
                reference_receipt = importlib.import_module(executor + ".module_receipt")
            with patch.dict(sys.modules, {"module_receipt": reference_receipt}):
                reference_executor = importlib.import_module(executor + ".module_operation")
        return SimpleNamespace(root=root, store=reference_store, executor=reference_executor,
                               mandate=reference_mandate, modules=(operation, recovery, return_operation))

    def complete_release(self, modules, case, rt, stamp, interrupted):
        op, rec, ret = modules
        p = case.p
        if interrupted:
            # The candidate exists and its CID is journaled, but start has not run.
            with patch.object(case.rt, "start", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                op.apply(p, stamp, rt)
            approved = rec.proposal(p, rt)
            result = rec.resume(p, rt, approved)
        else:
            result = op.apply(p, stamp, rt)
        if p["migration"]["mode"] == "dedicated":
            self.assertEqual(result["status"], "GATED", result)
            stage = result["migrationSha256"]
            if interrupted:
                migrate = case.rt.migrate

                def lost_migration_response(*args):
                    migrate(*args)
                    raise KeyboardInterrupt

                with patch.object(case.rt, "migrate", lost_migration_response), self.assertRaises(KeyboardInterrupt):
                    op.migrate(p, stamp, stage, rt)
                self.assertEqual(rec.resume(p, rt, rec.proposal(p, rt))["migrationSha256"], stage)
            result = op.migrate(p, stamp, stage, rt, recover=interrupted)
        self.assertEqual(result["status"], "READY", result)

        if interrupted and p["migration"]["mode"] == "none":
            signal = case.rt.signal

            def lost_restore_response(cid):
                signal(cid)
                raise KeyboardInterrupt

            with patch.object(case.rt, "signal", lost_restore_response), self.assertRaises(KeyboardInterrupt):
                ret.run(p, stamp, rt)
            returned = ret.run(p, stamp, rt, recover=True)
        else:
            returned = ret.run(p, stamp, rt)
        root = Path(p["journal"]) / stamp
        self.assertEqual(op.read(root, "return-receipt.json"), returned)
        self.assertEqual(op.read(root, "receipt.json"), result)
        if p["migration"]["mode"] == "dedicated":
            self.assertEqual((returned["status"], returned["reason"]), ("HELD", "DATABASE_CHANGED"))
        else:
            self.assertEqual((returned["status"], returned["restoredCid"]), ("ROLLED_BACK", fixture.OLD))

    def run_release(self, modules, case, interrupted, exercise):
        op, rec, _ = modules
        p = case.p
        journal = Path(p["journal"])
        journal.mkdir()
        try:
            rt = Trace(case.rt, op.Docker(p))
            planned = op.plan(p, rt)
            self.assertEqual(planned["status"], "PLANNED", planned)
            stamp = planned["planSha256"]
            if exercise is None:
                self.complete_release(modules, case, rt, stamp, interrupted)
            else:
                exercise(op, rec, case, rt, stamp)
            self.assertEqual(len(rt.creates), 1)
            return {"plan": json.dumps(planned).encode(), "inspect": json.dumps(case.rt.docs).encode(),
                    "CREATE": rt.creates[0], "planSha256": stamp.encode(), "Docker calls": rt.calls,
                    "journal": {f.relative_to(journal): f.read_bytes()
                                for f in journal.rglob("*") if f.is_file()}}
        finally:
            shutil.rmtree(journal)

    def compare(self, mode, interrupted=False, exercise=None, *, rollback_diagnostic=None):
        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.p.pop("fingerprintKeyFile")
        case.p["journal"] = str(case.root / "journal")
        blob, baseline_db = case.rt.blob, case.db
        self.assertNotIn("configDelta", case.p)
        results = []
        for modules in (self.reference, (operation, recovery, return_operation)):
            case.db = copy.deepcopy(baseline_db)
            case.rt = fixture.Engine(case.p, blob)
            case.rt.database = lambda old: copy.deepcopy(case.db)
            if mode == "dedicated":
                case.dedicated()
            self.assertEqual(case.p["migration"]["mode"], mode)
            results.append(self.run_release(modules, case, interrupted, exercise))
        expected, actual = results
        if rollback_diagnostic:
            path = Path(expected["planSha256"].decode()) / "receipt.json"
            receipt = expected["journal"][path]
            old, new = (b'"rollbackReason":' + json.dumps(reason).encode() for reason in rollback_diagnostic)
            self.assertEqual(receipt.count(old), 1)
            expected["journal"][path] = receipt.replace(old, new)
        for key in expected:
            with self.subTest(field=key):
                self.assertEqual(expected[key], actual[key])

    def test_DEP_58Q_10_legacy_flyway_bytes(self):
        self.compare_legacy_flyway_bytes()

    def compare_legacy_flyway_bytes(self):
        import test_module_release_java as java
        import importlib
        with java.fixture("udp") as (p, initial, rows, history):
            p["journal"] = str(Path(p["inbox"]) / "journal")
            journal = Path(p["journal"])
            results = []
            for op, _, ret in (self.reference, (operation, recovery, return_operation)):
                journal.mkdir()
                rt = Trace(copy.deepcopy(initial), op.Docker(p))
                fw = importlib.import_module(op.__package__ + ".flyway")
                with patch.object(fw, "inventory", return_value=rows):
                    plan = op.plan(p, rt)
                    stage = op.apply(p, plan["planSha256"], rt)
                    send = rt.engine.signal
                    def launch(cid):
                        send(cid)
                        if cid == fixture.NEW:
                            history.append(rows[1])
                    with patch.object(rt.engine, "signal", launch):
                        ready = op.migrate(p, plan["planSha256"], stage["migrationSha256"], rt)
                    returned = ret.run(p, plan["planSha256"], rt)
                self.assertEqual((ready["status"], returned["status"]), ("READY", "ROLLED_BACK"))
                results.append((rt.calls, rt.creates, json.dumps([plan, stage, ready, returned, rt.engine.docs]).encode(),
                                {f.relative_to(journal): f.read_bytes() for f in journal.rglob("*") if f.is_file()}))
                del history[1:]
                shutil.rmtree(journal)
            self.assertEqual(*results)

    def test_DEP_58Q_11_first_install_bytes(self):
        self.compare_first_install_bytes()

    def compare_first_install_bytes(self):
        import importlib
        import test_module_install as first
        with tempfile.TemporaryDirectory() as tmp:
            p = first.setup_profile(tmp)
            blob = fixture.artifact(p, Path(tmp))
            journal = Path(tmp) / "journal"
            p["journal"] = str(journal)
            results = []
            for op in (self.reference[0], operation):
                journal.mkdir()
                install = importlib.import_module(op.__package__ + ".install_operation")
                spec = importlib.import_module(op.__package__ + ".frame_spec")
                engine = first.Engine(p, blob)
                rt = Trace(engine, op.Docker(p), create_id=fixture.OLD)
                with patch.object(spec, "bind_facts", return_value=({}, {"ino": 42})):
                    plan = install.plan(p, rt)
                    ready = install.apply(p, plan["planSha256"], rt)
                    returned = install.rollback(p, plan["planSha256"], rt)
                self.assertEqual(ready["status"], "READY", ready)
                self.assertEqual(returned["status"], "ROLLED_BACK", returned)
                results.append((rt.calls, rt.creates, json.dumps([plan, ready, returned, engine.docs]).encode(),
                                {f.relative_to(journal): f.read_bytes() for f in journal.rglob("*") if f.is_file()}))
                shutil.rmtree(journal)
            self.assertEqual(*results)

    def test_DEP_58Q_17_legacy_none_denial_and_public_annotation(self):
        self.compare_legacy_none_denial_and_public_annotation()

    def test_DEP_58QB_06_missing_migration_keeps_public_location(self):
        outcomes = []
        for policy in (self.reference_mandate, mandate):
            req = dict(module="mcp", operation="module-release", phase="rollback", run="1", attempt="1",
                       digest="a" * 64, commit="b" * 40)
            with self.assertRaises(KeyError) as missing:
                try:
                    policy.validate(req, {"modules": {"mcp": {}}})
                except KeyError as error:
                    import traceback
                    last = traceback.extract_tb(error.__traceback__)[-1]
                    outcomes.append(f"{type(error).__name__}@{Path(last.filename).name}:{last.lineno}")
                    raise
            self.assertEqual(missing.exception.args, ("migration",))
        self.assertEqual(outcomes, ["KeyError@mandate.py:46", "KeyError@mandate.py:81"])

    def compare_legacy_none_denial_and_public_annotation(self):
        case = fixture.ReleaseTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.p.pop("fingerprintKeyFile")
        case.p["migration"] = {"mode": "none", "rollbackCompatible": True}
        outputs = []
        for modules, source in ((self.reference, self.reference_root), ((operation, recovery, return_operation), fixture.ROOT)):
            op, _, ret = modules
            rt = Trace(copy.deepcopy(case.rt), op.Docker(case.p))
            planned = op.plan(case.p, rt)
            stamp = planned["planSha256"]
            with self.assertRaisesRegex(op.Held, "^INVALID_RETURN_PLAN$") as held:
                ret.run(case.p, stamp, rt)
            public = {"status": planned["status"], "digest": stamp, "candidateImageId": case.p["ci"]["imageId"],
                      "predecessorImageId": case.p["oldImage"]}
            summary, annotation = io.StringIO(), io.StringIO()
            with patch.object(sys, "path", list(sys.path)), patch.dict(sys.modules), redirect_stdout(annotation):
                sys.modules.pop("release_review", None)
                render = runpy.run_path(str(source / ".github/scripts/module-release.py"))["module_review"]
                render(summary, case.p["module"], "plan", public, "apply", None)
            outputs.append((json.dumps(planned).encode(), rt.calls, summary.getvalue().encode(),
                            annotation.getvalue().encode(), str(held.exception).encode()))
        self.assertEqual(*outputs)

    def test_DEP_58Q_22_reference_from_design(self):
        import importlib
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "dep58q_design"
            archive = subprocess.check_output(["git", "archive", "--format=zip", "c8851aba", "tools/module_release",
                                               ".github/scripts/module-release.py", ".github/scripts/release_review.py"],
                                              cwd=fixture.ROOT)
            with zipfile.ZipFile(io.BytesIO(archive)) as files:
                files.extractall(source)
            with patch.object(sys, "path", [directory, *sys.path]):
                self.reference = tuple(importlib.import_module("dep58q_design.tools.module_release." + name)
                                       for name in ("operation", "recovery", "return_operation"))
                self.reference_root = source
                self.compare("none")
                self.compare("none", interrupted=True)
                self.compare("dedicated", interrupted=True)
                self.compare_legacy_flyway_bytes()
                self.compare_first_install_bytes()
                self.compare_legacy_none_denial_and_public_annotation()

    def test_DEP_58LF_05_none(self):
        self.compare("none", interrupted=False)

    def test_DEP_58LJ_04_busy_lock_public_error_matches_release(self):
        profile = json.loads(fixture.PROFILE.with_name("mcp.example.json").read_bytes())
        self.assertNotIn("configDelta", profile)
        reference = executor_with_busy_lock(self.reference_root, self.reference_mandate, profile)
        actual = executor_with_busy_lock(fixture.ROOT, mandate, profile)
        self.assertEqual(reference, ((1, "", "A2_EVIDENCE_UNPROVEN/BlockingIOError@ouf-a2-executor:54\n"), 1, 1))
        self.assertEqual(actual, reference)

    def test_DEP_58LL_03_apply_without_review_request_matches_release(self):
        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        req = dict(case.req, phase="apply", digest="a" * 64)
        outcomes = []
        for name, executor in (("release", self.reference_executor), ("candidate", module_operation)):
            root = case.root / name
            root.mkdir()
            with patch.object(executor.operation, "Docker", return_value=case.rt):
                owner = executor.ModuleRelease(case.cfg, root, req)
                (owner.path / "plan.review").write_bytes(b'{"review":"fixture"}')
                with self.assertRaises(executor.Held) as held:
                    owner.execute("fixture")
            receipt = (owner.path / "apply.held").read_bytes()
            outcomes.append((str(held.exception), receipt))
        self.assertEqual(json.loads(outcomes[0][1])["reason"],
                         "RELEASE_IO_OR_INPUT_ERROR/KeyError@module_operation.py:186")
        expected = json.loads(outcomes[0][1])
        expected["reason"] = "RELEASE_IO_OR_INPUT_ERROR/KeyError@module_operation.py:229"
        expected["lastClaim"] = "none"
        message = outcomes[0][0].replace("module_operation.py:186", "module_operation.py:229")
        for role, row in expected["residual"].items():
            if isinstance(row, dict):
                message = message.replace(f"{role}={row['state']}({row['cid']})",
                                          f"{role}={row['state']}({row['cid']},nets={row['networks']})")
        self.assertEqual(outcomes[1], (message + " claim=none", mandate.canonical(expected)))

    def test_DEP_58LL_04_executor_dispatch_error_matches_release(self):
        outcomes = []
        for root in (self.reference_root, fixture.ROOT):
            with patch.object(sys, "path", list(sys.path)), patch.object(sys, "dont_write_bytecode", True):
                executor = runpy.run_path(str(root / "scripts/ouf-a2-executor"))
            dispatch = executor["dispatch"]
            with patch.dict(dispatch.__globals__, authorize=Mock(), ModuleRelease=Mock(side_effect=OSError)):
                try:
                    dispatch({"operation": "module-release"}, {}, None, None)
                except OSError as error:
                    outcomes.append(executor["public_error"](error))
                else:
                    self.fail("missing dispatch error")
        self.assertEqual(outcomes[0], "A2_EVIDENCE_UNPROVEN/OSError@ouf-a2-executor:33")
        self.assertEqual(outcomes[1], outcomes[0])

    def test_DEP_58LL_05_malformed_profile_retains_release_diagnostic(self):
        expected = self.reference[0].plan(None, runtime=object())
        self.assertEqual(expected["reason"], "RELEASE_IO_OR_INPUT_ERROR/TypeError@contract.py:87")
        self.assertEqual(operation.plan(None, runtime=object()),
                         dict(expected, reason="RELEASE_IO_OR_INPUT_ERROR/TypeError@contract.py:89"))

    def test_DEP_58LN_01_transport_transient_read_without_token(self):
        path = fixture.PROFILE.with_name("mcp.example.json")
        profile = path.read_text(encoding="utf-8")
        self.assertNotIn("configDelta", json.loads(profile))
        for package in ("dep58lf_reference.tools.module_release", "tools.module_release"):
            with self.subTest(package=package), ExitStack() as stack:
                enter = stack.enter_context
                enter(patch.dict(os.environ))
                os.environ.pop("GH_TOKEN", None)
                enter(patch.object(sys, "argv", ["transport", str(path), "1", "2", "."]))
                read = enter(patch.object(Path, "read_text", side_effect=[OSError("transient"), profile]))
                enter(patch.dict(sys.modules))
                sys.modules.pop(package + ".transport", None)
                with self.assertRaises(SystemExit) as held:
                    runpy.run_module(package + ".transport", run_name="__main__")
                self.assertEqual(held.exception.code, "TRANSPORT_IO_OR_INPUT_ERROR")
                read.assert_called_once_with(encoding="utf-8")

    def test_DEP_58LN_02_transport_help_with_stdin_open(self):
        outputs = []
        for root in (self.reference_root, fixture.ROOT):
            module = "tools.module_release.transport"
            launch = ["-m", module]
            if os.name == "nt":
                # Windows has pipes but no /dev/stdin. Bind that path to the child's real input pipe.
                launch = ["-c", "import pathlib, runpy, sys\n"
                          "open_path = pathlib.Path.open\n"
                          "def open_input(path, *args, **kwargs):\n"
                          "    return sys.stdin if path.as_posix() == '/dev/stdin' else open_path(path, *args, **kwargs)\n"
                          "pathlib.Path.open = open_input\n"
                          f"runpy.run_module({module!r}, run_name='__main__', alter_sys=True)"]
            cmd = [sys.executable, "-B", *launch, "--help", "/dev/stdin"]
            with subprocess.Popen(cmd, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as cli:
                try:
                    # communicate() would send EOF, masking a read before argparse.
                    self.assertEqual(cli.wait(timeout=10), 0)
                except subprocess.TimeoutExpired:
                    cli.kill()
                    cli.communicate()
                    self.fail("transport --help waited for EOF")
                outputs.append(cli.communicate())
        self.assertIn(b"--module", outputs[0][0])
        self.assertEqual(outputs[0][1], b"")
        self.assertEqual(outputs[1], outputs[0])

    def test_DEP_58LM_01_installer_plan_preserves_first_error(self):
        case = installer_fixture.Bootstrap()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.inst.ROOT.mkdir()
        installed = case.inst.ROOT / "profile.json"
        marker = "private-installer-delta"
        delta = json.dumps({"modules": {"mcp": {"configDelta": marker}}}).encode()
        for proposed, current, diagnostic in ((b"{}", b"{", "INSTALL_PROFILE_FIELDS"),
                                              (b"{", delta, "JSONDecodeError")):
            case.path.write_bytes(proposed)
            installed.write_bytes(current)
            for root in (self.reference_root, fixture.ROOT):
                with self.subTest(root=root, diagnostic=diagnostic):
                    main = runpy.run_path(str(root / "scripts/install-ouf-a2.py"))["main"]
                    out, err, effect = io.StringIO(), io.StringIO(), Mock()
                    with ExitStack() as stack:
                        enter = stack.enter_context
                        enter(patch.dict(main.__globals__, ROOT=case.inst.ROOT, safe=case.inst.safe,
                                         sys=SimpleNamespace(flags=SimpleNamespace(isolated=True)),
                                         manifest=effect, installation_lock=effect, install=effect))
                        read = enter(patch.object(Path, "read_bytes", autospec=True, side_effect=Path.read_bytes))
                        enter(patch.object(sys, "argv", ["install", "plan", str(case.path)]))
                        enter(patch.object(os, "geteuid", return_value=0, create=True))
                        enter(patch.object(os, "umask"))
                        enter(redirect_stdout(out))
                        enter(redirect_stderr(err))
                        with self.assertRaises(ValueError) as caught:
                            main()
                    read.assert_called_once_with(case.path)
                    if diagnostic == "JSONDecodeError":
                        self.assertIs(type(caught.exception), json.JSONDecodeError)
                    else:
                        self.assertEqual(str(caught.exception), diagnostic)
                    self.assertNotIn(marker, str(caught.exception))
                    self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
                    effect.assert_not_called()
                    case.inst.subprocess.check_output.assert_not_called()
                    self.assertEqual(list(case.inst.ROOT.iterdir()), [installed])
                    self.assertEqual(installed.read_bytes(), current)

    def test_DEP_58LO_01_installer_plan_public_errors_and_read_faults(self):
        profile = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / "profile.json"
        fields = b"ValueError: INSTALL_PROFILE_FIELDS", "INSTALL_PROFILE_FIELDS"
        unproven = "INSTALL_INPUT_OR_IO_UNPROVEN"
        for policy, fail_read, legacy_error, reason in (
                ({}, 0, *fields),
                ({}, 1, b"OSError: [Errno 5] simulated read failure", unproven),
                ({}, 2, *fields),
                (None, 0, b"TypeError:", unproven),
                ({"modules": ["configDelta"]}, 0, *fields),
                ({"modules": {"mcp": "configDelta"}}, 0, *fields)):
            with self.subTest(policy=policy, fail_read=fail_read):
                profile.write_text(json.dumps(policy), encoding="utf-8")
                expected = installer_plan(self.reference_root, profile, fail_read)
                actual = installer_plan(fixture.ROOT, profile, fail_read)
                self.assertEqual((expected.returncode, expected.stdout), (1, b""))
                self.assertIn(legacy_error, expected.stderr.splitlines()[-1])
                self.assertEqual((actual.returncode, actual.stderr), (2, b""))
                self.assertEqual(json.loads(actual.stdout), {"status": "HELD", "reason": reason})

    def test_DEP_58LO_02_installer_plan_denies_delta_without_value(self):
        case = installer_fixture.Bootstrap()
        self.addCleanup(case.doCleanups)
        case.setUp()
        marker = "private-installer-delta"
        policy = json.loads(case.path.read_bytes())
        policy["modules"]["mcp"]["configDelta"] = marker
        case.path.write_text(json.dumps(policy), encoding="utf-8")
        actual = installer_plan(fixture.ROOT, case.path, fail_read=2)
        self.assertEqual((actual.returncode, actual.stderr), (2, b""))
        self.assertEqual(json.loads(actual.stdout), {"status": "HELD", "reason": "INVALID_DELTA"})
        self.assertNotIn(marker.encode(), actual.stdout)

    def test_DEP_58LO_03_changed_hunks_preserve_release_lines(self):
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=fixture.ROOT)

        def library_module(source):
            return not any(isinstance(node, ast.If) and
                           any(isinstance(name, ast.Name) and name.id == "__name__" for name in ast.walk(node.test))
                           for node in ast.walk(ast.parse(source)))

        # Guard merged T2 source locations, including T2 files added since main.
        # Also check later edits to files that already existed at the merge.
        scope = ("--", "tools/", "scripts/", ".github/scripts/")
        names = ("diff", "--no-renames", "--name-only", "-z")
        t2_paths = git(*names, "--diff-filter=AMT", INTEGRATED_REFERENCE, T2_SOURCE_REFERENCE, *scope)
        self.assertTrue(t2_paths)
        later_paths = git(*names, "--diff-filter=MDT", T2_SOURCE_REFERENCE, *scope)
        paths = set(os.fsdecode(t2_paths + later_paths).split("\0")) - {""}
        # A file reverted byte-for-byte to T2 still needs its later baseline check.
        references = dict.fromkeys(G3_DRIVER_SOURCE_PATHS, G3_DRIVER_SOURCE_REFERENCE)
        references.update(SEMANTIC_T2_SOURCE_REFERENCES)
        references.update(CERT_RENEWAL_SOURCE_REFERENCES)
        references.update(NIGHT_0607_SOURCE_REFERENCES)
        references.update(MORNING_0712_SOURCE_REFERENCES)
        references.update(D107_SOURCE_REFERENCES)
        references.update(M8_D104_SOURCE_REFERENCES)
        references.update(dict.fromkeys(APISIX_KEY_SOURCE_HUNKS, APISIX_KEY_SOURCE_REFERENCE))
        references.update(dict.fromkeys(D136_SOURCE_PATHS, D136_SOURCE_REFERENCE))
        references.update(dict.fromkeys(D139_SOURCE_PATHS, D139_SOURCE_REFERENCE))
        references.update(dict.fromkeys(RUNNER_SOURCE_PATHS, RUNNER_SOURCE_REFERENCE))
        references.update(dict.fromkeys(INSTALLER_09_SOURCE_PATHS, INSTALLER_09_SOURCE_REFERENCE))
        references.update(dict.fromkeys(A2_JOINT_SOURCE_PATHS, A2_JOINT_SOURCE_REFERENCE))
        references.update(dict.fromkeys(D144_SOURCE_PATHS, D144_SOURCE_REFERENCE))
        references.update(dict.fromkeys(INSTALLER_CHAIN_SOURCE_PATHS, INSTALLER_CHAIN_SOURCE_REFERENCE))
        paths.update(references)
        # D-163A exact working-tree seals, normalized to repository LF.
        import hashlib
        for path, expected in {
            "tools/privileged_executor/host-register.json": "29a1be65a8c247554163698dafe022b25dc15412bf6985ebb627add3df7f89a8",
            "tools/privileged_executor/mandate.py": "1f980435e30e08d2d959bc9c4283200b24f9fad7c260dfcace4ad7ad5ffbd081",
            "scripts/install-ouf-a2.py": "7f1482e67b1e7509f0747066e1f792068630e8174162cfc6145b68ee6b87e40a",
            "tools/site_profile/projections.py": "d4dbe1da1cf6a4d074086ec80aa09c3ac238b1d79b80407f7afb26f81ac42a14",
            "tools/site_profile/consumers.py": "ae056386bbec258ddf8b98f4cd31e9e7878c9a6a330e37b0550e8b4cec5bc670",
        }.items():
            data = (fixture.ROOT / path).read_text(encoding="utf-8").encode()
            self.assertEqual(hashlib.sha256(data).hexdigest(), expected, path)
            paths.discard(path)
        checks = {(path, references.get(path, T2_SOURCE_REFERENCE)) for path in paths}
        for path, reference in sorted(checks):
            with self.subTest(path=path, reference=reference):
                original = git("show", f"{reference}:{path}")
                diff = git("diff", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv",
                           "--unified=0", reference, "--", path)
                if reference == RUNNER_SOURCE_REFERENCE:
                    self.assertEqual(diff, b"", path)
                self.assertNotIn(b"Binary files ", diff)
                for hunk in re.finditer(rb"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,(\d+))? @@", diff, re.M):
                    old, removed, added = (int(n or 1) for n in hunk.groups())
                    if reference == APISIX_KEY_SOURCE_REFERENCE and path in APISIX_KEY_SOURCE_HUNKS:
                        self.assertIn((old, removed, added), APISIX_KEY_SOURCE_HUNKS[path], hunk[0])
                        continue
                    if removed == added:
                        continue
                    self.assertEqual((removed, old), (0, len(original.splitlines())), hunk[0])
                    self.assertTrue(path.endswith(".py") and library_module(original) and
                                    library_module((fixture.ROOT / path).read_bytes()), hunk[0])

    def test_DEP_58LM_02_executor_preserves_malformed_request_errors(self):
        marker = "private-executor-delta"
        request = b'{"request":{"operation":"module-release","module":"mcp"},"token":"fixture"}'
        for raw, diagnostic in ((request[:-1], "A2_EVIDENCE_UNPROVEN/JSONDecodeError@ouf-a2-executor:49"),
                                (request.ljust(8194), "REQUEST_LIMIT"),
                                (request[:-1].ljust(8193) + b"}", "REQUEST_LIMIT")):
            for profile in ({}, {"configDelta": marker}):
                with self.subTest(length=len(raw), delta=bool(profile)):
                    for root, policy in ((self.reference_root, self.reference_mandate), (fixture.ROOT, mandate)):
                        with ExitStack() as stack:
                            guards = [stack.enter_context(patch.object(owner, name))
                                      for owner, name in ((policy, "validate"), (module_operation, "Journal"),
                                                          (module_operation.operation, "Docker"),
                                                          (module_operation.operation, "request"))]
                            result = executor_with_busy_lock(root, policy, profile, raw_request=raw)
                        for guard in guards:
                            guard.assert_not_called()
                        self.assertEqual(result, ((1, "", diagnostic + "\n"), 0, 0))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux flock")
    def test_DEP_58LM_04_malformed_request_releases_shared_lock_on_exit(self):
        import fcntl
        from multiprocessing import get_context

        directory = self.enterContext(tempfile.TemporaryDirectory())
        probe = os.open(directory, os.O_DIRECTORY)
        self.addCleanup(os.close, probe)

        def reject(root, policy):
            # A fresh open in the child gives the CLI its own file description.
            fd = os.open(directory, os.O_DIRECTORY)
            result = executor_with_busy_lock(root, policy, {"configDelta": "private-lock-delta"},
                                             raw_request=b" " * 8194, installation_fd=fd)
            self.assertEqual(result, ((1, "", "REQUEST_LIMIT\n"), 0, 0))
            with self.assertRaises(BlockingIOError):
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # The CLI leaves fd open until process exit.

        for root, policy in ((self.reference_root, self.reference_mandate), (fixture.ROOT, mandate)):
            with self.subTest(root=root):
                child = get_context("fork").Process(target=reject, args=(root, policy))
                child.start()
                child.join(10)
                if child.is_alive():
                    child.kill()
                    child.join()
                self.assertEqual(child.exitcode, 0)
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(probe, fcntl.LOCK_UN)

    def test_DEP_58LF_06_none_interrupted_apply_and_return(self):
        self.compare("none", interrupted=True)

    def test_DEP_58LF_07_dedicated(self):
        self.compare("dedicated", interrupted=False)

    def test_DEP_58QG_03_every_no_delta_file_read(self):
        """Discover ordered reads from the pinned release, including repeated opens of one file."""
        self.read_fault_matrix(("none", "dedicated", "spring-flyway"))

    def test_DEP_58QG_03_executor_file_reads(self):
        self.read_fault_matrix(("executor-none", "executor-dedicated", "executor-signed-none", "executor-signed-dedicated"))

    def test_DEP_58QL_key_read_faults(self):
        self.read_fault_matrix(("private-none", "private-dedicated", "private-spring-flyway", "executor-private-dedicated"))

    def test_DEP_58QM_09_retention_catalog_read_fault(self):
        from test_module_release_retention_032 import RetentionFixture
        errors = []
        for executor in (self.reference_executor, module_operation):
            with ExitStack() as stack:
                case = mcp.Release()
                stack.callback(case.doCleanups)
                case.setUp()
                self.assertNotIn("configDelta", case.p)
                case.p.pop("fingerprintKeyFile")
                if executor is self.reference_executor:
                    stack.enter_context(patch.dict(case.dispatch.__globals__, ModuleRelease=executor.ModuleRelease,
                                                   authorize=self.reference_mandate.authorize))
                    stack.enter_context(patch.object(executor.operation, "Docker", return_value=case.rt))
                    stack.enter_context(patch.object(self.reference_store, "trusted", lambda path, **kw: Path(path)))
                    stack.enter_context(patch.object(self.reference_store, "sync_dir"))
                retention = executor.retention
                fixture_case = RetentionFixture()
                stack.callback(fixture_case.doCleanups)
                fixture_case.setUp(release=case, retention_module=retention)
                witness = fixture_case.root / "retention-catalog.json"
                original = Path.read_bytes
                hits = []

                def fail_catalog(path):
                    if path == witness:
                        hits.append(path)
                        raise OSError("injected")
                    return original(path)

                outcomes = []
                for phase, run in ((retention.ADMIN, "2"), (retention.BATCH, "3")):
                    if phase == retention.BATCH:
                        fixture_case.call(retention.ADMIN, run=run)
                    with patch.object(Path, "read_bytes", fail_catalog), self.assertRaisesRegex(
                            executor.Held, r"RELEASE_IO_OR_INPUT_ERROR/OSError@") as held:
                        fixture_case.call(phase, run=run)
                    self.assertEqual(hits, [witness])
                    hits.clear()
                    self.assertEqual(len(fixture_case.work), 1)
                    self.assertFalse((fixture_case.root / "retention-batch.json").exists())
                    outcomes.append(str(held.exception))
                fixture_case.call(retention.ADMIN, run="4")
                fixture_case.call(retention.BATCH, run="4")
                self.assertEqual(len(fixture_case.work), 2)
                errors.append(outcomes)
        self.assertEqual(errors[1], [f"{error} claim=release-signal.json" for error in errors[0]])
        print("I/O matrix: 4 injected reads (retention-catalog.json, admin and batch, both executors)", flush=True)

    def read_fault_matrix(self, modes):
        reference = self.integrated
        total = 0
        for mode in modes:
            spring = mode.endswith("spring-flyway")
            for interrupted in ((False,) if mode.startswith("executor-") else (False, True)):
                for modules in (reference.modules, (operation, recovery, return_operation)):
                    pinned = modules is reference.modules
                    if "private" in mode and pinned:
                        continue
                    op, rec, ret = modules
                    with ExitStack() as setup:
                        import store
                        storage = reference.store if pinned else store
                        sync_storage = storage.sync_dir
                        directory = Path(setup.enter_context(tempfile.TemporaryDirectory()))
                        (directory / "descriptor").touch()
                        jar = directory / "root/app/app.jar"
                        jar.parent.mkdir(parents=True)
                        if spring:
                            import test_module_release_java as java
                            p, initial, rows, history = setup.enter_context(java.fixture("udp", jar=jar))
                        else:
                            case = mcp.Release()
                            case.setUp()
                            setup.callback(case.doCleanups)
                            p, initial = case.p, case.rt
                            baseline_db = copy.deepcopy(case.db)
                        if "private" in mode:
                            if spring:
                                key = directory / ".release-hmac.key"
                                key.touch(mode=0o600)
                                key.write_bytes(os.urandom(32))
                                p["fingerprintKeyFile"] = str(key)
                            initial.docs[fixture.OLD]["HostConfig"]["LogConfig"] = {
                                "Type": "splunk", "Config": {"splunk-token": "fixture"}}
                        proc = ProcessFiles(directory, p)
                        docker = importlib.import_module(op.__package__ + ".docker")
                        setup.enter_context(patch.object(docker, "Path", proc.proc_path))
                        setup.enter_context(patch.object(docker, "os", proc))
                        setup.enter_context(patch.object(docker.signal, "SIGUSR1", 10, create=True))
                        setup.enter_context(patch.object(op.flyway, "os", proc))
                        adapter = docker.Docker(p)
                        parent = Path(p["inbox"]) / "read-matrix"
                        p["journal"] = str(parent)

                        if mode.startswith("executor-"):
                            executor = reference.executor if pinned else module_operation
                            policy = reference.mandate if pinned else mandate
                            setup.enter_context(patch.dict(sys.modules, {"store": storage}))
                            setup.enter_context(patch.dict(case.dispatch.__globals__,
                                {"ModuleRelease": executor.ModuleRelease, "authorize": policy.authorize}))
                            setup.enter_context(patch.object(executor, "read", storage.read))
                            setup.enter_context(patch.object(executor, "save", storage.save))
                            setup.enter_context(patch.object(executor, "Journal", storage.Journal))
                            setup.enter_context(patch.object(storage, "trusted", lambda path, **kw: Path(path)))
                            if "signed" in mode:
                                signer = executor.module_receipt
                                public = directory / "receipt-public.der"
                                der = signer.ED25519_SPKI + bytes(range(32))
                                public.write_bytes(der)
                                private = directory / "receipt-private"
                                private.touch()
                                p["receiptSigning"] = {"publicKey": {"path": str(public), "sha256": fixture.sha(der)},
                                                       "privateKey": str(private)}
                                setup.enter_context(patch.object(signer, "trusted", storage.trusted))
                                # Only OpenSSL is doubled. Key bindings, key reads, signature publication
                                # and verification use the signer shipped by each release.
                                def openssl(command, **kwargs):
                                    output = der if command[1] == "pkey" else bytes(64) if "-sign" in command else b""
                                    return subprocess.CompletedProcess(command, 0, stdout=output)
                                setup.enter_context(patch.object(signer.subprocess, "run", openssl))
                            setup.enter_context(patch.object(storage, "sync_dir", sync_storage))
                            if os.name != "posix":
                                setup.enter_context(patch.object(os, "O_DIRECTORY", 1 << 28, create=True))
                            case.root = parent

                        def replay(fault):
                            parent.mkdir()
                            engine = copy.deepcopy(initial)
                            if spring:
                                del history[1:]
                                send = engine.signal
                                def launch(cid):
                                    send(cid)
                                    if cid == fixture.NEW:
                                        history.append(rows[1])
                                engine.signal = launch
                            else:
                                case.rt, case.db = engine, copy.deepcopy(baseline_db)
                                if mode.endswith("dedicated"):
                                    case.dedicated()
                            def process(doc, gated):
                                proc.state = "gated" if doc["Id"] in engine.gates else "running"
                                return adapter.process(doc, gated)
                            engine.process = process
                            events = []
                            phase = "plan"
                            def visit(kind, name):
                                # Names containing content digests differ between temporary installations.
                                name = re.sub(r"[a-f0-9]{64}", "digest", str(name))
                                # Each release uses its own versioned administrative journal name.
                                if mode.startswith("executor-") and name == executor.retention.ADMIN + ".start.json":
                                    name = "mcp-retention-admin.start.json"
                                events.append((phase, kind, name))
                                if len(events) == fault:
                                    raise OSError("injected")
                            fd_open, zip_open = os.open, zipfile.ZipFile.open
                            read_bytes = Path.read_bytes
                            in_read_bytes = False
                            def bytes_read(path):
                                nonlocal in_read_bytes
                                visit("read_bytes", path.name)
                                in_read_bytes = True
                                try:
                                    return read_bytes(path)
                                finally:
                                    in_read_bytes = False
                            def traced_open(original):
                                def opened(path, mode="r", *args, **kwargs):
                                    if not in_read_bytes and "r" in mode and not isinstance(path, int):
                                        visit("open", Path(path).name)
                                    return original(path, mode, *args, **kwargs)
                                return opened
                            def fd_read(path, flags, *args, **kwargs):
                                if not flags & (os.O_WRONLY | os.O_CREAT):
                                    visit("os.open", Path(path).name)
                                if os.name != "posix" and flags == getattr(os, "O_DIRECTORY", None):
                                    return fd_open(directory / "descriptor", os.O_RDONLY)
                                return fd_open(path, flags, *args, **kwargs)
                            def member_read(archive, name, mode="r", *args, **kwargs):
                                if mode == "r":
                                    visit("member", getattr(name, "filename", name))
                                return zip_open(archive, name, mode, *args, **kwargs)

                            try:
                                with (patch.object(builtins, "open", traced_open(builtins.open)),
                                      patch.object(io, "open", traced_open(io.open)),
                                      patch.object(Path, "read_bytes", bytes_read), patch.object(os, "open", fd_read),
                                      patch.object(zipfile.ZipFile, "open", member_read), patch.object(os, "fsync")):
                                    if mode.startswith("executor-"):
                                        case.req["run"] = "1"
                                        case.approvals.clear()
                                        with patch.object(executor.operation, "Docker", return_value=engine), \
                                             patch.object(executor.return_operation, "Docker", return_value=engine):
                                            result = case.call("plan", policy.intent(dict(case.req, phase="plan")), approved=False)
                                            phase = "apply"
                                            stamp = result["digest"]
                                            result = case.call(phase, stamp)
                                            if result["status"] == "GATED":
                                                phase = "migrate"
                                                result = case.call(phase, result["digest"])
                                            if "signed" in mode:
                                                phase = "verify"
                                                release = executor.ModuleRelease(case.cfg, case.root, case.req)
                                                release.previous_release()
                                            # The previous READY release can own a completed retention worker.
                                            for worker in executor.retention.COMMAND:
                                                (parent / stamp / (worker + ".start.json")).write_text(json.dumps({"cid": "d" * 64}))
                                            phase = "return"
                                            result = case.call("rollback", stamp, run="2")
                                    else:
                                        result = op.plan(p, engine)
                                    if result["status"] == "PLANNED":
                                        stamp = result["planSha256"]
                                        phase = "apply"
                                        if interrupted:
                                            try:
                                                with patch.object(engine, "start", side_effect=KeyboardInterrupt):
                                                    result = op.apply(p, stamp, engine)
                                            except KeyboardInterrupt:
                                                phase = "recovery-plan"
                                                approved = rec.proposal(p, engine)
                                                phase = "resume"
                                                result = rec.resume(p, engine, approved)
                                        else:
                                            result = op.apply(p, stamp, engine)
                                        if result["status"] == "GATED":
                                            phase = "migrate"
                                            result = op.migrate(p, stamp, result["migrationSha256"], engine)
                                        if result["status"] == "READY":
                                            phase = "return"
                                            if interrupted and mode != "dedicated":
                                                deliver = engine.signal
                                                def lost_signal(cid):
                                                    deliver(cid)
                                                    raise KeyboardInterrupt
                                                try:
                                                    with patch.object(engine, "signal", lost_signal):
                                                        result = ret.run(p, stamp, engine)
                                                except KeyboardInterrupt:
                                                    phase = "resume-return"
                                                    result = ret.run(p, stamp, engine, recover=True)
                                            else:
                                                result = ret.run(p, stamp, engine)
                            except Exception as exc:
                                if mode.startswith("executor-") and isinstance(exc, (executor.Held, policy.Held)):
                                    result = {"status": "HELD", "reason": str(exc)}
                                else:
                                    result = {"status": "raised", "reason": op.reason(exc)}
                            finally:
                                shutil.rmtree(parent)
                            return events, {k: result[k] for k in ("status", "reason", "rollbackReason") if k in result}

                        trace, outcome = replay(None)
                        if "private" in mode:
                            indices = [i for i, (_, kind, name) in enumerate(trace, 1)
                                       if kind == "os.open" and name == ".release-hmac.key"]
                            self.assertTrue(indices, outcome)
                            self.assertIn("return", {phase for phase, _, _ in trace}, outcome)
                            for i in indices:
                                with self.subTest(mode=mode, interrupted=interrupted, occurrence=i):
                                    reached, actual = replay(i)
                                    self.assertEqual(trace[:i], reached[:i])
                                    self.assertIn("FINGERPRINT_KEY_UNAVAILABLE", str(actual))
                            total += len(indices)
                        elif pinned:
                            self.assertIn(outcome["status"], ("ROLLED_BACK", "HELD"))
                            self.assertIn("return", {row[0] for row in trace}, (outcome, trace[-20:]))
                            opens = {(kind, name) for _, kind, name in trace}
                            self.assertTrue({("open", "status"), ("read_bytes", "cmdline")} <= opens, opens)
                            if spring:
                                self.assertIn(("os.open", "app.jar"), opens)
                            if mode.startswith("executor-"):
                                for worker in executor.retention.COMMAND:
                                    worker = "mcp-retention-admin" if worker == executor.retention.ADMIN else worker
                                    self.assertIn(("return", "read_bytes", worker + ".start.json"), trace)
                            if "signed" in mode:
                                signing = "migrate" if mode.endswith("dedicated") else "apply"
                                for phase in (signing, "verify"):
                                    self.assertIn((phase, "read_bytes", public.name), trace)
                            expected_trace = trace
                            expected = [replay(i)[1] for i in range(1, len(trace) + 1)]
                        else:
                            self.assertEqual(trace, expected_trace)
                            for i, (event, expected_outcome) in enumerate(zip(trace, expected), 1):
                                with self.subTest(mode=mode, interrupted=interrupted, occurrence=i, read=event):
                                    reached, actual = replay(i)
                                    self.assertEqual(reached[:i], trace[:i])
                                    self.assertEqual(actual, expected_outcome)
                            total += len(trace)
                            print("I/O", mode, "resume" if interrupted else "apply", len(trace), flush=True)
        print("I/O matrix:", total, "injected reads", flush=True)

    def test_DEP_58QM_01_predecessor_receipt_uses_issuing_release(self):
        case = fixture.ReleaseTest()
        case.setUp()
        self.addCleanup(case.doCleanups)
        p, rt = case.p, case.rt
        p["migration"] = {"mode": "none", "rollbackCompatible": True}
        rt.docs[fixture.OLD]["Config"]["Env"].append("PGPASSWORD=fixture")
        reference = self.reference[0]
        historical = {k: v for k, v in p.items() if k != "fingerprintKeyFile"}
        stamp = reference.plan(historical, rt)["planSha256"]
        receipt = reference.apply(historical, stamp, rt)
        self.assertEqual(receipt["status"], "READY", receipt)
        doc = rt.docs[receipt["successorCid"]]
        previous = {**receipt, "imageId": doc["Image"]}
        p["retainedName"] += "-next"
        fixture.artifact(p, case.root, image_env=["PUBLIC=next"])
        expected = reference.plan(p, rt, previous_release=lambda: previous)
        self.assertEqual(expected["status"], "PLANNED", expected)
        current = operation.plan(p, rt, previous_release=lambda: previous)
        self.assertEqual(current["status"], expected["status"], current)
        self.assertEqual(current["plan"]["predecessorPlanSha256"], stamp)
        self.assertNotEqual(current["plan"]["oldFrameSha256"], receipt["successorFrameSha256"])
        with patch.dict(doc, RestartCount=doc["RestartCount"] + 1):
            self.assertEqual(operation.plan(p, rt, previous_release=lambda: previous)["reason"], "PREDECESSOR_CHANGED")
        # A keyed receipt must never fall back to the historical SHA-256.
        keyed = dict(previous, fingerprintRun=current["plan"]["fingerprintRun"])
        self.assertEqual(operation.plan(p, rt, previous_release=lambda: keyed)["reason"], "PREDECESSOR_CHANGED")
        keyed["successorFrameSha256"] = current["plan"]["oldFrameSha256"]
        self.assertEqual(operation.plan(p, rt, previous_release=lambda: keyed), current)

    def test_DEP_58QM_02_flag_without_operand_matches_release(self):
        case = fixture.ReleaseTest()
        case.setUp()
        self.addCleanup(case.doCleanups)
        Path(case.p.pop("fingerprintKeyFile")).unlink()
        labels = case.rt.docs[fixture.OLD]["Config"]["Labels"]
        for flag in ("--password", "client --password", '["client","--password"]'):
            with self.subTest(flag=flag), patch.dict(labels, client=flag):
                expected = self.reference[0].plan(case.p, case.rt)
                self.assertEqual(expected["status"], "PLANNED", expected)
                self.assertEqual(operation.plan(case.p, case.rt), expected)
        with patch.dict(labels, client="client --password operand"):
            self.assertEqual(operation.plan(case.p, case.rt)["reason"], "FINGERPRINT_KEY_UNAVAILABLE")

    def test_DEP_58QN2_password_with_leading_dash_binds_request_with_hmac(self):
        from tools.module_release.fingerprints import mac

        case = fixture.ReleaseTest()
        case.setUp()
        self.addCleanup(case.doCleanups)
        p, rt = case.p, case.rt
        key = Path(p["fingerprintKeyFile"]).read_bytes()
        labels = rt.docs[fixture.OLD]["Config"]["Labels"]
        for command in ("wget --password -1234", '["wget","--password","-1234"]'):
            with self.subTest(command=command), patch.dict(labels, client=command):
                request = frame.request(rt.inspect(fixture.OLD), p["ci"]["imageId"], frame.provenance_labels(p))
                result = operation.plan(p, rt)
                self.assertEqual(result["status"], "PLANNED", result)
                plan = result["plan"]
                self.assertNotEqual(plan["requestSha256"], operation.digest(request))
                expected = mac(key, [p["module"], plan["fingerprintRun"]], "request", request)
                self.assertEqual(plan["requestSha256"], expected)
                with patch.dict(p, fingerprintKeyFile=None):
                    self.assertEqual(operation.plan(p, rt)["reason"], "FINGERPRINT_KEY_UNAVAILABLE")

    def test_DEP_58QN2_return_verifies_frames_from_historical_ready(self):
        case = mcp.Release()
        case.setUp()
        self.addCleanup(case.doCleanups)
        p, rt = case.p, case.rt
        rt.docs[fixture.OLD]["Config"]["Env"].append("PGPASSWORD=fixture")
        historical = {k: v for k, v in p.items() if k != "fingerprintKeyFile"}
        reference = self.reference[0]
        stamp = reference.plan(historical, rt)["planSha256"]
        receipt = reference.apply(historical, stamp, rt)
        self.assertEqual(receipt["status"], "READY", receipt)
        successor = rt.docs[receipt["successorCid"]]
        events = list(rt.events)
        with patch.dict(rt.docs[fixture.OLD]["Config"], Env=["PGPASSWORD=changed"]):
            self.assertEqual(return_operation.run(p, stamp, rt)["reason"], "RETURN_BASELINE_CHANGED")
        with patch.dict(successor, RestartCount=successor["RestartCount"] + 1):
            self.assertEqual(return_operation.run(p, stamp, rt)["reason"], "IMMEDIATE_SUCCESSOR_CHANGED")
        self.assertEqual(rt.events, events)
        result = return_operation.run(p, stamp, rt)
        self.assertEqual(result["status"], "ROLLED_BACK", result)
        self.assertEqual(result["restoredCid"], fixture.OLD)

    def test_DEP_58QL_clean_plan_bytes(self):
        import test_module_release_java as java
        with ExitStack() as stack:
            case = mcp.Release()
            case.setUp()
            stack.callback(case.doCleanups)
            case.dedicated()
            case.rt.docs[fixture.OLD]["Config"]["Labels"]["client"] = "psql -p5432"
            case.rt.docs[fixture.OLD]["Config"]["Labels"]["description"] = "basic readiness check"
            p, engine, _, _ = stack.enter_context(java.fixture("udp"))
            flag = "--feature.mode=off"
            p["gate"]["command"].append(flag)
            engine.docs[fixture.OLD]["Config"]["Cmd"] = list(p["gate"]["command"])
            engine.docs[fixture.OLD]["Args"] = fixture.ENTRY[1:] + p["gate"]["command"]
            p["candidate"] = {"removeArgs": [flag]}
            for profile, rt in ((case.p, case.rt), (p, engine)):
                reference_input = {k: v for k, v in profile.items() if k != "fingerprintKeyFile"}
                expected = self.reference[0].plan(reference_input, rt)
                self.assertEqual(expected["status"], "PLANNED", expected)
                with patch.object(operation.public_output, "read_key", side_effect=AssertionError("unneeded key")):
                    self.assertEqual(operation.plan(profile, rt), expected)

    def test_DEP_58QL_16_clean_manifest_matches_reference(self):
        case = installer_fixture.Bootstrap()
        case.setUp()
        self.addCleanup(case.doCleanups)
        policy = json.loads(case.path.read_bytes())
        del policy["modules"]["vertical-mock"]
        Path(policy.pop("fingerprintKeyFile")).unlink()
        case.path.write_text(json.dumps(policy))
        files = case.inst.inspect(case.path)
        manifest = runpy.run_path(str(self.reference_root / "scripts/install-ouf-a2.py"))["manifest"]
        with patch.dict(manifest.__globals__, ROOT=case.inst.ROOT, safe=case.inst.safe):
            self.assertEqual(case.inst.manifest(files), manifest(files))

    def test_credential_matrix_near_names_match_reference_without_delta(self):
        names = ("TOKENIZER", "TOKENIZER_STATUS", "KEYBOARD_LAYOUT", "PASSAGE", "SECRETARY", "MONKEY")
        for name in (*names, "psql"):
            with self.subTest(name=name), ExitStack() as stack:
                case = mcp.Release()
                case.setUp()
                stack.callback(case.doCleanups)
                case.p.pop("fingerprintKeyFile")
                case.dedicated()
                if name == "psql":
                    case.rt.docs[fixture.OLD]["Config"]["Labels"]["client"] = "psql --password mcp"
                else:
                    case.rt.docs[fixture.OLD]["Config"]["Env"].append(name + "=PLANNED")
                outputs = []
                for op in (self.reference[0], module_operation.operation):
                    adapter = importlib.import_module(op.__package__ + ".docker").Docker
                    with patch.object(case.rt, "client", adapter):
                        outputs.append(op.plan(case.p, case.rt))
                self.assertEqual(outputs[0]["status"], "PLANNED")
                self.assertEqual(outputs[0], outputs[1])
        print(f"Credentials: {len(names)} no-delta control names and psql --password mcp match {REFERENCE[:8]}", flush=True)

    def test_DEP_58QE_05_mcp_return_plan_io_location(self):
        historical = "RELEASE_IO_OR_INPUT_ERROR/OSError@return_operation.py:40"
        integrated = "RELEASE_IO_OR_INPUT_ERROR/OSError@return_operation.py:93"

        def exercise(op, rec, case, rt, stamp):
            import importlib
            ret = importlib.import_module(op.__package__ + ".return_operation")
            self.assertEqual(op.apply(case.p, stamp, rt)["status"], "READY")
            read = Path.read_bytes
            def fail(path):
                if path.name == "plan.json":
                    raise OSError("fixture")
                return read(path)
            with patch.object(Path, "read_bytes", fail):
                result = ret.run(case.p, stamp, rt)
            self.assertEqual((result["status"], result["reason"]),
                             ("HELD", historical if op is self.reference[0] else integrated))
        self.compare("none", exercise=exercise)

        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        stamp = case.planned()["digest"]
        self.assertEqual(case.call("apply", stamp)["status"], "READY")
        read = Path.read_bytes
        def fail_plan(path):
            if path == Path(case.p["journal"]) / stamp / "plan.json":
                raise OSError("fixture")
            return read(path)
        with patch.object(Path, "read_bytes", fail_plan), self.assertRaisesRegex(mandate.Held, re.escape(integrated)):
            case.call("rollback", stamp, run="2")
        self.assertEqual(json.loads((case.root / "2" / "rollback.result").read_bytes()),
                         {"status": "HELD", "planSha256": stamp, "reason": integrated})

    def test_DEP_58QI_01_allowed_migration_bytes_and_digest(self):
        argv = ["/usr/local/bin/ouf-mcp", "migrate"]

        def exercise(op, rec, case, rt, stamp):
            result = op.apply(case.p, stamp, rt)
            self.assertEqual(result["status"], "GATED")
            stage = op.read(Path(case.p["journal"]) / stamp, "migration-plan.json")
            self.assertEqual(stage["migration"]["command"], argv)
            self.assertEqual(result["migrationSha256"], op.digest(stage))
        self.compare("dedicated", exercise=exercise)

        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.dedicated()
        network = next(iter(case.p["networks"]))
        case.p["configDelta"] = {"aliases": {network: ["reviewed-db-client"]}}
        stamp = case.planned()["digest"]
        gated = case.call("apply", stamp)
        stage = operation.read(Path(case.p["journal"]) / stamp, "migration-plan.json")
        self.assertEqual(stage["migration"]["command"], argv)
        self.assertEqual(case.call("migrate", gated["digest"])["status"], "READY")

    def test_DEP_58LF_08_dedicated_interrupted_apply_and_migration(self):
        self.compare("dedicated", interrupted=True)

    def test_DEP_58LI_04_created_publication_io_error(self):
        def exercise(op, rec, case, rt, stamp):
            link = op.os.link

            def publish(source, dest):
                if dest.name == "created.json":
                    raise OSError("synthetic publication failure")
                link(source, dest)

            with patch.object(op.os, "link", publish):
                result = op.apply(case.p, stamp, rt)
            self.assertEqual((result["status"], result["rollback"], result["restoredCid"]),
                             ("HELD", "ROLLED_BACK", fixture.OLD))
            self.assertEqual(result["reason"], "RELEASE_IO_OR_INPUT_ERROR/OSError@operation.py:139")
            self.assertEqual(op.read(Path(case.p["journal"]) / stamp, "receipt.json"), result)

        for mode in ("none", "dedicated"):
            with self.subTest(mode=mode):
                self.compare(mode, exercise=exercise)

    def test_DEP_58LI_05_interrupted_start_and_failed_resume(self):
        def exercise(op, rec, case, rt, stamp):
            record = op.record

            def interrupt(root, name, data):
                if name == "start-generation.json":
                    if reason != "START_GENERATION_UNCONFIRMED":
                        record(root, name, data)
                    raise KeyboardInterrupt
                record(root, name, data)

            with patch.object(op, "record", interrupt), self.assertRaises(KeyboardInterrupt):
                op.apply(case.p, stamp, rt)
            if reason == "START_GENERATION_CHANGED":
                case.rt.stop(fixture.NEW)
            if reason == "READINESS_NOT_UP":
                case.rt.fault = "readiness"
            with self.assertRaises(op.Held) as held:
                rec.resume(case.p, rt, rec.proposal(case.p, rt))
            self.assertEqual(str(held.exception), reason)

        for reason in ("START_GENERATION_UNCONFIRMED", "START_GENERATION_CHANGED", "READINESS_NOT_UP"):
            with self.subTest(reason=reason):
                self.compare("none", exercise=exercise)

    def test_DEP_58LI_06_lost_predecessor_start_response(self):
        def exercise(op, rec, case, rt, stamp):
            case.rt.fault = "readiness"
            start = case.rt.start

            def unreliable_start(cid):
                if cid != fixture.OLD or started:
                    start(cid)
                if cid == fixture.OLD:
                    raise OSError("synthetic lost response")

            with patch.object(case.rt, "start", unreliable_start):
                result = op.apply(case.p, stamp, rt)
            self.assertEqual((result["status"], result["reason"], result["rollback"]),
                             ("HELD", "READINESS_NOT_UP", "HELD"))
            self.assertEqual(op.read(Path(case.p["journal"]) / stamp, "receipt.json"), result)
            with self.assertRaisesRegex(op.Held, "^TERMINAL_HELD_REQUIRES_OWNER$"):
                rec.resume(case.p, rt, rec.proposal(case.p, rt))

        for started in (False, True):
            with self.subTest(started=started):
                self.compare("none", exercise=exercise, rollback_diagnostic=(
                    "RELEASE_IO_OR_INPUT_ERROR/OSError@operation.py:392",
                    "RELEASE_IO_OR_INPUT_ERROR/OSError@operation.py:411"))


class WithoutDelta(unittest.TestCase):
    def test_DEP_58L_06_legacy_create_bytes(self):
        case = fixture.ReleaseTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        old = case.rt.inspect(fixture.OLD)
        image = case.p["ci"]["imageId"]
        expected = copy.deepcopy(old["Config"])
        expected.pop("MacAddress")
        expected["Image"] = image
        expected["HostConfig"] = dict(old["HostConfig"], OomKillDisable=False)
        expected["NetworkingConfig"] = {"EndpointsConfig": {
            name: {"IPAMConfig": {"IPv4Address": ep["IPAddress"]}, "Aliases": ep["Aliases"]}
            for name, ep in old["NetworkSettings"]["Networks"].items()}}
        self.assertEqual(json.dumps(frame.request(old, image)).encode(), json.dumps(expected).encode())

    def test_DEP_58LE_05_dedicated_without_delta_requires_release_receipt(self):
        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.dedicated()
        stamp = operation.plan(case.p, case.rt)["planSha256"]
        with patch.object(operation, "start_candidate", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            operation.apply(case.p, stamp, case.rt)
        events = list(case.rt.events)
        result = return_operation.run(case.p, stamp, case.rt, recover=True)
        self.assertEqual(result.get("reason"), "OPERATION_IN_PROGRESS_OR_INTERRUPTED")
        self.assertEqual(events, case.rt.events)
        self.assertFalse((Path(case.p["journal"]) / stamp / "return-intent.json").exists())

    def test_DEP_58LE_05_legacy_restore_start_claim(self):
        case = mcp.Release()
        self.addCleanup(case.doCleanups)
        case.setUp()
        stamp = operation.plan(case.p, case.rt)["planSha256"]
        self.assertEqual(operation.apply(case.p, stamp, case.rt)["status"], "READY")
        with patch.object(case.rt, "start", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            return_operation.run(case.p, stamp, case.rt)
        self.assertEqual(operation.read(Path(case.p["journal"]) / stamp, "restore-start.json"), {"cid": fixture.OLD})

    def test_DEP_58LE_05_none_without_delta_preserves_rollback_scope(self):
        import mandate

        case = fixture.ReleaseTest()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.p["migration"] = {"mode": "none", "rollbackCompatible": True}
        stamp = case.planned()
        req = dict(commit="c"*40, run="1", attempt="1", operation="module-release",
                   module=case.p["module"], phase="rollback", digest=stamp)
        with self.assertRaisesRegex(mandate.Held, "MODULE_REQUEST_SCOPE"):
            mandate.validate(req, {"commit": req["commit"], "modules": {req["module"]: case.p}})
        with self.assertRaisesRegex(operation.Held, "INVALID_RETURN_PLAN"):
            return_operation.run(case.p, stamp, case.rt, recover=True)

    def test_DEP_58LM_03_native_checkout_includes_reference_history(self):
        path = fixture.ROOT / ".github/workflows/privileged-executor-native.yml"
        self.assertRegex(path.read_text(encoding="utf-8"), r"(?m)^\s*fetch-depth:\s*0\s*$")
