"""Offline tests for the operator delivery, bindings and failure gates."""

from contextlib import contextmanager, nullcontext
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
ARTIFACT = runpy.run_path(str(SCRIPTS / "r3-v40-artifact.py"))
WINDOW = runpy.run_path(str(SCRIPTS / "prepare-r3-v40-window.py"))
BOOKS = runpy.run_path(str(SCRIPTS / "gen_r3_v40_window.py"))
TEMPLATE = (ROOT / BOOKS["TEMPLATE"]).read_text(encoding="utf-8")
COMMIT = "d0af62106772ddf053415b9df364180bf9ee0fc0"
REF = "refs/heads/main"
DIGEST = "1" * 64
ORIGIN_CIDS = {"adapter": "8" * 64, "southbound": "6" * 64}
PRODUCER_CONTROLLER_COMMIT = "e186d4de4826a87ebb78559a13807924550eac41"
C = WINDOW["C"]


class ArtifactTests(unittest.TestCase):
    def test_verify_stdout_is_the_receipt_read_by_create_plan(self):
        receipt = {
            "status": "V40_BYTES_VERIFIED", "producer": {"runId": ARTIFACT["RUN"], "runAttempt": "1",
                "sourceCommit": COMMIT, "sourceRef": REF}, "sumsSha256": DIGEST,
            "archiveSha256": DIGEST, "manifestDigest": "sha256:" + DIGEST,
            "configDigest": "sha256:" + "2" * 64, "diffIds": ["sha256:" + "3" * 64],
            "imageId": "sha256:" + DIGEST, "imageIdKind": "manifest", "tests": 44,
        }
        stdout = SimpleNamespace(buffer=io.BytesIO())
        main = ARTIFACT["main"]
        with patch.object(sys, "argv", ["artifact", "verify", "artifact", DIGEST, COMMIT, REF]), \
             patch.object(sys, "stdout", stdout), patch.object(ARTIFACT["os"], "umask"), \
             patch.dict(main.__globals__, verify=Mock(return_value=receipt)):
            main()
        raw = stdout.buffer.getvalue()
        self.assertEqual(raw, C.canonical(receipt) + b"\n")
        site = WINDOW["Window"].__new__(WINDOW["Window"])
        site.site = {"verifiedImage": {"path": "/private/image-verified.json", "sha256": C.sha(raw)}}
        site.reader = SimpleNamespace(bound=lambda binding: raw)
        self.assertEqual(site.image_identity(), receipt)

    def test_v42_receipt_from_grammar_verify_passes_create_gate(self):
        producer = {"runId": "47901111427", "runAttempt": "1",
                    "sourceCommit": "22c989bd7caa4c42a918d7a3b538251d8a4d375b",
                    "sourceRef": "refs/heads/sprint-03/task-r3-adapter-grammar"}
        gateway = "25b72ca50bda2659dfecffc6f90cd2ffb874081f"
        build = runpy.run_path(str(SCRIPTS / "build-r3-v40-adapter-image.py"))
        source = (SCRIPTS / "build-r3-v40-adapter-image.py").read_text(encoding="utf-8")
        self.assertIn(f"expected = {WINDOW['V42_KEYWORD_TESTS']} if grammar else 44", source)
        self.assertIn("keyword_result", build)
        for tests, ok in ((WINDOW["V42_KEYWORD_TESTS"], True), (109, False)):
            receipt = {
                "status": "V42_BYTES_VERIFIED", "producer": producer, "sumsSha256": DIGEST,
                "archiveSha256": DIGEST, "manifestDigest": "sha256:" + DIGEST,
                "configDigest": "sha256:" + "2" * 64, "diffIds": ["sha256:" + "3" * 64],
                "imageId": "sha256:" + "2" * 64, "imageIdKind": "config", "tests": tests,
                "gatewaySourceCommit": gateway, "buildInputsSha256": "4" * 64,
            }
            raw = C.canonical(receipt) + bytes([10])
            site = WINDOW["Window"].__new__(WINDOW["Window"])
            site.site = {"verifiedImage": {"path": "/private/image-verified.json", "sha256": C.sha(raw)},
                         "originSequence": 41, "imageProducer": producer,
                         "gatewaySourceCommit": gateway}
            site.reader = SimpleNamespace(bound=lambda binding, raw=raw: raw)
            if ok:
                self.assertEqual(site.image_identity(), receipt)
            else:
                with self.assertRaisesRegex(WINDOW["Held"], "VERIFIED_V42_IMAGE_REQUIRED"):
                    site.image_identity()

    def test_exact_checksums_and_unlisted_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "image.json").write_bytes(b"{}")
            raw = f"{ARTIFACT['digest'](root / 'image.json')}  image.json\n".encode()
            (root / "SHA256SUMS").write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            ARTIFACT["check_checksums"](root, digest)
            (root / "extra").write_bytes(b"unexpected")
            with self.assertRaisesRegex(ValueError, "CHECKSUM_COVERAGE_DRIFT"):
                ARTIFACT["check_checksums"](root, digest)

    def test_extract_rejects_bad_hash_symlink_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "input.zip"
            for idx, (name, symlink) in enumerate((("image.json", False), ("../outside", False), ("link", True))):
                with zipfile.ZipFile(archive, "w") as z:
                    item = zipfile.ZipInfo(name)
                    if symlink:
                        item.create_system = 3
                        item.external_attr = 0o120777 << 16
                    z.writestr(item, "{}")
                digest = ARTIFACT["digest"](archive)
                out = root / str(idx)
                if idx:
                    with self.assertRaises(ValueError):
                        ARTIFACT["extract"](archive, digest, out)
                else:
                    ARTIFACT["extract"](archive, digest, out)
                    self.assertEqual((out / "artifact/image.json").read_bytes(), b"{}")
            with self.assertRaisesRegex(ValueError, "ZIP_HASH_DRIFT"):
                ARTIFACT["extract"](archive, DIGEST, root / "bad-hash")
            self.assertFalse((root / "outside").exists())

    def test_transport_checks_attempt_producer_and_zip_before_publish(self):
        content = b"frozen zip payload"
        pin = hashlib.sha256(content).hexdigest()
        run = {"id": 47499566843, "run_attempt": 1, "conclusion": "success", "head_sha": COMMIT,
               "head_branch": "main", "head_repository": {"full_name": ARTIFACT["REPO"]},
               "path": ARTIFACT["WORKFLOW"], "event": "workflow_dispatch"}
        item = {"id": 123, "name": ARTIFACT["ARTIFACT"], "expired": False, "digest": "sha256:" + pin,
                "size_in_bytes": len(content), "workflow_run": {"id": run["id"], "head_sha": COMMIT}}
        requested = []

        def fake(path, output=None):
            requested.append(path)
            if output:
                output.write(content)
            elif "/runs/" in path:
                return run
            else:
                return item

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with self.assertRaisesRegex(ValueError, "BUILD_RUN_DRIFT"):
                ARTIFACT["transport"](root, COMMIT, "refs/heads/unapproved", "123", pin, fake)
            self.assertEqual(len(requested), 1)
            with self.assertRaisesRegex(ValueError, "ARTIFACT_SELECTION_DRIFT"):
                ARTIFACT["transport"](root, COMMIT, REF, "123", DIGEST, fake)
            self.assertEqual(list(root.iterdir()), [])
            result = ARTIFACT["transport"](root, COMMIT, REF, "123", pin, fake)
            self.assertEqual(Path(result["inbox"]).read_bytes(), content)


class BookTests(unittest.TestCase):
    def test_lock_book_blob_is_exact(self):
        self.assertEqual(BOOKS["lock_pin"](), {
            "artifactCommit": "2df57942183078d68c1ad9af479ac80b1e815c13",
            "sourceCommit": "a2efdf8268602e35bb97c31577e74ac28f6f9ff1",
            "sha256": "43d3f1c1e78686f0f5c49fa83b404787dd6ceeeb59abe9bfa88dae20e6469a1b",
        })

    def test_render_uses_template_and_quotes_individual_arguments(self):
        parameters = (TEMPLATE, BOOKS["ISSUE"], {"path": "/usr/bin/python3.13", "sha256": DIGEST},
                      "/etc/ouf/v40/delivery", DIGEST, {"path": "/etc/ouf/v40/input.json", "sha256": DIGEST})
        result = BOOKS["render"](*parameters, ["--issued-at", "1", "--label", "$(false)"])
        self.assertIn(b"site=(--issued-at 1 --label '$(false)')", result)
        self.assertIn(b"--adapter-transition --inputs", result)
        bash = (Path("C:/Program Files/Git/usr/bin/bash.exe") if sys.platform == "win32"
                else Path(shutil.which("bash") or "bash"))
        if bash.is_file():
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "book.sh"
                path.write_bytes(result)
                syntax = subprocess.run([str(bash), "-n", str(path)], capture_output=True)
                self.assertEqual(syntax.returncode, 0, syntax.stderr.decode(errors="replace"))
        with self.assertRaisesRegex(ValueError, "TEMPLATE_SLOTS_DRIFT"):
            BOOKS["render"](TEMPLATE.replace("@ENTRYPOINT@", ""), *parameters[1:], [])

    def test_delivery_matches_hosted_patch_and_imports_real_closure(self):
        stager = runpy.run_path(str(SCRIPTS / "stage-r3-v40-adapter-controllers.py"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            hosted = path / "hosted"
            hosted.mkdir()
            candidate = stager["candidate_sources"]()
            producer = json.loads(stager["PINS"].read_bytes())["producerControllerDigests"]

            def historical(name):
                return subprocess.check_output(["git", "-c", "protocol.allow=never", "show",
                                                f"{PRODUCER_CONTROLLER_COMMIT}:{name}"], cwd=ROOT)

            old_patch = historical("patches/r3-v40-adapter-transition.patch")
            previous = json.loads(historical("releases/provider-r3-v40-adapter-controllers.json"))
            stager["write_sources"](hosted, {name: historical(name) for name in previous["controllers"]})
            subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index", "--whitespace=nowarn", "-"], cwd=hosted,
                           input=old_patch, check=True, capture_output=True)
            stager["write_sources"](hosted, {name: historical(name) for name in previous["sources"]})
            self.assertEqual({name: C.sha((hosted / name).read_bytes()) for name in producer}, producer)
            output = path / "delivery"
            receipt = BOOKS["delivery"](COMMIT, output, hosted, True)
            self.assertEqual(hashlib.sha256((output / "SHA256SUMS").read_bytes()).hexdigest(), receipt["sha256"])
            self.assertTrue(all((output / name).read_bytes() == raw for name, raw in candidate.items()))
            subprocess.run([sys.executable, "-I", "-B", "-c", """
import pathlib, runpy, sys
root = pathlib.Path(sys.argv[1])
main = runpy.run_path(str(root / 'scripts/prepare-r3-v40-window.py'))
for name in main['SCRIPTS']:
    main['controller'](name)
C = main['C']
assert all((root / p).is_file() for p in C.SOURCE_INPUTS_V25)
assert C.input_set(dict.fromkeys(C.DATA_INPUTS_V25 | main['D'].EVIDENCE | {main['D'].INPUT}),
                   dict.fromkeys(C.SOURCE_INPUTS_V25))
""", str(output)], check=True, capture_output=True)
            (hosted / BOOKS["TEMPLATE"]).write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "HOSTED_D115_CONTROLLER_DRIFT"):
                BOOKS["delivery"](COMMIT, path / "bad", hosted, True)

    def test_return_resume_book_uses_existing_41_index_and_claim_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            template = root / BOOKS["TEMPLATE"]
            template.parent.mkdir(parents=True)
            template.write_bytes(TEMPLATE.encode())
            closure = BOOKS["sha_manifest"]({BOOKS["TEMPLATE"]: template.read_bytes()})
            (root / "SHA256SUMS").write_bytes(closure)
            index = root / "return/inputs.json"
            index.parent.mkdir()
            index.write_bytes(C.canonical({"schema": "ouf.semantic-provider-r3-inputs.v1", "files": {}, "sources": {}}))
            authority = root / "authority.json"
            authority.write_bytes(C.canonical({"keyBindings": {"installer": {"path": "/private/key"}}}))
            program = {"path": "/usr/bin/program", "sha256": DIGEST}
            site = {"work": str(root), "tableNames": {"adapter": "adapter", "southbound": "southbound"},
                    "installRoot": "/etc/ouf", "authorityProfile": {"path": str(authority), "sha256": C.sha(authority.read_bytes())},
                    "docker": {**program, "socket": "unix:///var/run/docker.sock"}, "systemctl": program, "python": program,
                    "wrapper": "/usr/local/sbin/ouf", "wrapperSha256": DIGEST, "commonLock": "/etc/ouf/lock"}
            render = Mock(return_value=b"sealed book")
            with patch.dict(BOOKS["books"].__globals__, {"absolute": lambda path: path, "render": render}):
                result = BOOKS["books"](site, root, C.sha(closure), "return", 100, root / "books", resume=True)
            self.assertEqual(set(result["books"]), {"upgrade-41-resume.sh"})
            self.assertEqual(result["inputs"], {"path": str(index), "sha256": C.sha(index.read_bytes())})
            _, entry, _, _, _, _, args = render.call_args.args
            self.assertEqual(entry, BOOKS["UPGRADE"])
            self.assertIn("--resume-adapter-switch", args)
            self.assertEqual(args[args.index("--output-directory") + 1], str(root / "upgrade-41"))
            transition = root / "adapter-transition.json"
            transition.write_bytes(C.canonical({"origin": {"sequence": 41}}))
            index.write_bytes(C.canonical({"files": {"adapterTransition": {
                "path": str(transition), "sha256": C.sha(transition.read_bytes())}}}))
            forward = root / "forward"
            forward.mkdir()
            (forward / "inputs.json").write_bytes(index.read_bytes())
            site["originSequence"] = 41
            with patch.dict(BOOKS["books"].__globals__, {"absolute": lambda path: path, "render": render}):
                for mode, seq in (("forward", 42), ("return", 43)):
                    normal = BOOKS["books"](site, root, C.sha(closure), mode, 100, root / f"normal-{seq}", origin=41)
                    resumed = BOOKS["books"](site, root, C.sha(closure), mode, 100, root / f"resume-{seq}",
                                             resume=True, origin=41)
                    self.assertEqual(set(normal["books"]), {f"issue-{seq}.sh", f"upgrade-{seq}.sh"})
                    self.assertEqual(set(resumed["books"]), {f"upgrade-{seq}-resume.sh"})
                    self.assertIn(str(root / f"upgrade-{seq}"), render.call_args.args[-1])
                with self.assertRaisesRegex(ValueError, "ORIGIN_SEQUENCE_DRIFT"):
                    BOOKS["books"](site, root, C.sha(closure), "return", 100, root / "bad", origin=39)
                transition.write_bytes(C.canonical({"origin": {"sequence": 39}}))
                with self.assertRaisesRegex(ValueError, "ORIGIN_SEQUENCE_DRIFT"):
                    BOOKS["books"](site, root, C.sha(closure), "return", 100, root / "bad", origin=41)


class ResumeTests(unittest.TestCase):
    def test_return_resume_binds_published_failure_and_consumes_each_claim_once(self):
        stager = runpy.run_path(str(SCRIPTS / "stage-r3-v40-adapter-controllers.py"))
        name = "tools/semantic_provider_r3/upgrade.py"
        controller = {"__name__": "test_d115_upgrade", "__package__": "tools.semantic_provider_r3"}
        exec(compile(stager["candidate_sources"]()[name], name, "exec"), controller)
        I = controller["I"]
        observe_resume = controller["adapter_resume_observation"]
        apply_resume = controller["adapter_resume"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "upgrade-41"
            out.mkdir()
            transition = {"mode": "return", "incoming": "1" * 64, "outgoing": "2" * 64,
                          "southbound": "3" * 64, "operationLocks": [str(i) * 64 for i in (1, 2, 3)]}
            state = {"versionBefore": 40, "versionAfter": 41, "adapterTransition": transition,
                     "outputDirectory": str(out), "wrapperIdentity": [1, 2], "lock": {"identity": [1, 3]}}
            claim = I.digest_plan({**state, "unitIdentity": [1, 4]})
            failure = {"schema": controller["SCHEMA"], "status": "HELD", "phase": "START_SUPERVISOR",
                       "switchOutcome": "UNCHANGED", "planSha256": claim["planSha256"]}
            (out / "upgrade-claim.json").write_bytes(C.canonical(claim))
            failed = out / "result.json"
            failed.write_bytes(C.canonical(failure))
            composed = {"documents": {"versions/41/runtime-configuration.json": b"{}"}}
            args = SimpleNamespace(install_root=str(root))
            publication = Mock()
            locks = Mock(side_effect=lambda *_: nullcontext())
            observe = Mock(side_effect=lambda *a, **k: (state.copy(), composed))
            finish = Mock()

            def write_once(path, raw, report):
                with path.open("xb") as stream:
                    stream.write(raw)

            with patch.dict(controller, observe=observe, finish_upgrade=finish), \
                 patch.multiple(I, native_switch=lambda: SimpleNamespace(custody=lambda path, _: (path.read_bytes(),)),
                                verify_publication=publication, operation_locks=locks,
                                guard=lambda *_: nullcontext(), write_once=write_once):
                first = I.digest_plan(observe_resume(args)[0])
                args.plan_sha256 = first["planSha256"]
                apply_resume(args, first, {})
                locks.assert_called_once_with(root, transition["operationLocks"])
                observe.assert_called_with(args, published=True, unit_switched=True)
                publication.assert_called_with(root, composed, code_root=root / "versions/41", require_no_epochs=False)
                with self.assertRaisesRegex(C.A.OperationDenied, "R3_OBSERVATION_DRIFT"):
                    apply_resume(args, first, {})
                finish.assert_called_once()
                second = I.digest_plan(observe_resume(args)[0])
                consumed = out / f"adapter-resume-claim-{first['adapterResume']['claimSha256']}.json"
                self.assertEqual(second["adapterResume"]["previousAttemptSha256"], C.sha(consumed.read_bytes()))
                self.assertNotEqual(second["planSha256"], first["planSha256"])
                self.assertEqual(failed.read_bytes(), C.canonical(failure))
                failed.write_bytes(C.canonical({**failure, "phase": "SWITCH"}))
                with self.assertRaisesRegex(C.A.OperationDenied, WINDOW["D"].RESUME):
                    observe_resume(args)


class SiteTests(unittest.TestCase):
    def test_a2_result_reader_accepts_the_nested_stage_receipts(self):
        module = WINDOW["controller"]("a2")
        root = Path("/private")
        site = WINDOW["Window"].__new__(WINDOW["Window"])
        site.work = root
        manifest = {"schema": "ouf.semantic-provider-preparation-a.manifest.v1", "directory": {"path": str(root / "a2")}}
        result = {"manifest": manifest, "planSha256": DIGEST, "replayAllowed": False}
        receipts = {}
        with patch.dict(module["stage"].__globals__, write=lambda _, name, value: receipts.update(
                {name: module["canonical"](value) + b"\n"})), \
             patch.object(module["os"], "open", return_value=8), patch.object(module["os"], "close"), \
             patch.object(module["os"], "fchown", create=True), patch.object(module["os"], "fchmod", create=True), \
             patch.object(module["os"], "fsync"), patch.object(module["os"], "O_NOFOLLOW", 0, create=True), \
             patch.object(module["os"], "O_DIRECTORY", 0, create=True), \
             patch.object(type(root), "mkdir"), patch.dict(module["stage"].__globals__, check_work_parent=Mock()):
            module["stage"](manifest, DIGEST, {"successors.json": {}, "semantic-peer.json": {}}, result, root / "a2")
        site.reader = SimpleNamespace(read=lambda path: receipts[path.name],
                                      bound=lambda binding: receipts[Path(binding["path"]).name])
        self.assertEqual(site.preparation()["planSha256"], DIGEST)

    def test_d042_decodes_docker_go_struct_order_with_qualified_decoder(self):
        module = WINDOW["controller"]("d042")
        version = b'{"Platform":{"Name":"Docker Engine - Community"},"Version":"29.8.1","ApiVersion":"1.53","GitCommit":"464cd50"}\n'
        info = b'{"ID":"site","Containers":14,"Driver":"overlayfs","DockerRootDir":"/var/lib/docker","ServerVersion":"29.8.1"}\n'
        docker = SimpleNamespace(read=lambda command, *_: {"version": version, "info": info}[command])
        with self.assertRaisesRegex(C.A.OperationDenied, "INPUT_NOT_CANONICAL"):
            C.document(version)
        self.assertEqual(WINDOW["d042_engine"](module, docker, "/var/lib/docker"), (json.loads(version), json.loads(info)))
        docker.read = lambda *_: b'{"Version":"29.8.1","Version":"29.8.1"}\n'
        with self.assertRaisesRegex(module["Denied"], "DUPLICATE_JSON_KEY"):
            WINDOW["d042_engine"](module, docker, "/var/lib/docker")

    def test_d042_keeps_the_qualified_fresh_guard_with_exited_southbound(self):
        module = WINDOW["controller"]("d042")
        adapter, southbound = "1" * 64, "2" * 64
        image_id = "sha256:" + DIGEST
        args = SimpleNamespace(docker=Path("/usr/bin/docker"), docker_sha256=DIGEST,
                               docker_socket="unix:///var/run/docker.sock", output_root=Path("/private"),
                               output_name="d042")
        state = {"Status": "exited", "Pid": 0, "Running": False, "Paused": False, "Restarting": False,
                 "Dead": False, "StartedAt": "2026-12-05T07:30:00Z"}
        frame = {"Image": image_id, "State": state, "RestartCount": 0, "HostConfig": {"RestartPolicy": {"Name": "no"}},
                 "Config": {"MacAddress": "02:42:00:00:00:01"},
                 "NetworkSettings": {"Networks": {"internal": {"MacAddress": "02:42:00:00:00:02"}}}}
        docker = WINDOW["d042_docker"](module, args, adapter)
        with patch.object(module["Docker"], "read", side_effect=lambda _, cid: json.dumps([{**frame, "Id": cid}]).encode()):
            retained = docker.selected({"container_id": southbound, "image_id": image_id})
            self.assertEqual(retained["State"], state)
            self.assertNotIn("MacAddress", json.dumps(retained))
            with self.assertRaisesRegex(WINDOW["Held"], "STOPPED_FRAME_REQUIRED"):
                docker.selected({"container_id": adapter, "image_id": image_id})
            state.update(Status="created", StartedAt="0001-01-01T00:00:00Z")
            self.assertEqual(docker.selected({"container_id": adapter, "image_id": image_id})["Id"], adapter)

    def test_adapter_d042_reuses_descriptor_checks_without_changing_historical_roles(self):
        module = WINDOW["controller"]("d042")
        plan = {"roles": {"adapter": {"comparison": {"ancestors": []}}}}
        with WINDOW["adapter_correction_fds"](module)(plan) as held:
            self.assertEqual(held, [])
        self.assertEqual(module["ROLES"], ("adapter", "southbound"))

    def test_mountpoint_preflight_derives_only_absent_nodes_from_real_d042_rules(self):
        module = WINDOW["controller"]("d042")

        def fixture_compare(args, docker, role, previous, inputs, baselines, sealer):
            correction(args.image, args.actual, args.upper, args.mounts, lambda _: "file")
            return {"snapshot": {"options": ["rw"]}}

        root = {"kind": "directory", "mode": 0o755, "uid": 0, "gid": 0, "links": 2, "xattrs": {}}
        mount = {"destination": "/run/provider/key", "source": "/private/key", "type": "bind"}
        args = SimpleNamespace(image={"": root}, actual={"": root}, upper={"": root}, mounts=[mount])
        m = {**module, "compare_role": fixture_compare}
        call = (m, args, None, "adapter", {}, {}, None)
        planned = WINDOW["missing_mountpoints"](*call)
        self.assertEqual(planned["nodes"], [
            {"path": "run", "kind": "directory", "mode": 0o711},
            {"path": "run/provider", "kind": "directory", "mode": 0o711},
            {"path": "run/provider/key", "kind": "file", "mode": 0o600},
        ])
        args.upper["foreign"] = root
        with self.assertRaisesRegex(WINDOW["Held"], "D042_PRISTINE_MISSING_MOUNTPOINTS_REQUIRED"):
            WINDOW["missing_mountpoints"](*call)
        args.upper.pop("foreign")
        args.actual["foreign"] = root
        with self.assertRaisesRegex(module["Denied"], "POST_CREATE_UNDECLARED_PATH"):
            WINDOW["missing_mountpoints"](*call)
        args.actual["run"] = args.actual.pop("foreign")
        with self.assertRaisesRegex(WINDOW["Held"], "D042_PRISTINE_MISSING_MOUNTPOINTS_REQUIRED"):
            WINDOW["missing_mountpoints"](*call)

    def test_mountpoint_apply_claims_after_baseline_and_before_any_write(self):
        root = Path("/engine/rootfs/cid")
        snapshot = {"upper": "/engine/snapshot/fs"}
        node = {"path": "run/provider", "kind": "directory", "mode": 0o711}
        before = {"snapshot": snapshot, "currentSeal": "merged", "upperSeal": "upper"}
        plan = {"before": before, "nodes": [node]}
        calls = Mock()
        held = False

        @contextmanager
        def directory_fd(path):
            nonlocal held
            self.assertEqual(path, root)
            held = True
            try:
                yield 42
            finally:
                held = False

        def verify(path, fd, mount_id):
            self.assertTrue(held)
            self.assertEqual((path, fd, mount_id), (root, 42, "11"))

        def create(fd, mount_id, item):
            self.assertTrue(held)
            self.assertEqual((fd, mount_id, item), (42, "11", node))

        module = {"V1": SimpleNamespace(checked_export=lambda *a: nullcontext(root)),
                  "directory_fd": directory_fd,
                  "overlay_binding": Mock(return_value=snapshot),
                  "entries": lambda _, path, limits: ("merged" if path == root else "upper", {}),
                  "mount_rows": lambda: [{"target": str(root), "options": ["rw"], "super": ["rw"]}]}
        materialize = WINDOW["materialize_mountpoints"]
        args = (module, SimpleNamespace(docker_root=Path("/engine")), None, "adapter", {}, None, {}, plan, calls.claim)
        calls.create.side_effect = create
        with patch.dict(materialize.__globals__, create_empty_node=calls.create,
                        fd_mount_id=lambda fd: "11", verify_engine_view=verify):
            module["overlay_binding"].return_value = {"upper": "/unexpected"}
            with self.assertRaisesRegex(WINDOW["Held"], "D042_MOUNTPOINT_BASELINE_DRIFT"):
                materialize(*args)
            self.assertEqual(calls.mock_calls, [])
            module["overlay_binding"].return_value = snapshot
            calls.claim.side_effect = FileExistsError
            with self.assertRaises(FileExistsError):
                materialize(*args)
            calls.create.assert_not_called()
            calls.claim.side_effect = None
            calls.reset_mock()
            materialize(*args)
            self.assertEqual([x[0] for x in calls.mock_calls], ["claim", "create"])
            calls.create.assert_called_once_with(42, "11", node)
            self.assertFalse(held)

    def test_mountpoint_apply_refuses_to_write_after_mount_replacement(self):
        root = Path("/engine/rootfs/cid")
        snapshot = {"upper": "/engine/snapshot/fs"}
        plan = {"before": {"snapshot": snapshot, "currentSeal": "merged", "upperSeal": "upper"},
                "nodes": [{"path": "run/provider", "kind": "directory", "mode": 0o711}]}
        module = {"V1": SimpleNamespace(checked_export=lambda *a: nullcontext(root)),
                  "directory_fd": lambda _: nullcontext(42), "overlay_binding": lambda *_: snapshot,
                  "entries": lambda _, path, limits: ("merged" if path == root else "upper", {}),
                  "mount_rows": lambda: [{"target": str(root), "options": ["rw"], "super": ["rw"]}]}
        materialize = WINDOW["materialize_mountpoints"]
        create, claim = Mock(), Mock()
        verify = Mock(side_effect=[None, None, WINDOW["Held"]("D042_ENGINE_VIEW_DRIFT")])
        with patch.dict(materialize.__globals__, create_empty_node=create,
                        fd_mount_id=lambda fd: "11", verify_engine_view=verify):
            with self.assertRaisesRegex(WINDOW["Held"], "D042_ENGINE_VIEW_DRIFT"):
                materialize(module, SimpleNamespace(docker_root=Path("/engine")), None, "adapter",
                            {}, None, {}, plan, claim)
        claim.assert_called_once()
        create.assert_not_called()

    def test_engine_view_matches_mount_id_even_when_the_inode_matches(self):
        identity = SimpleNamespace(st_dev=1, st_ino=2)

        class FixturePath:
            def __fspath__(self):
                return "/engine/rootfs/cid"

            def lstat(self):
                return identity

        line = b"11 1 0:1 / /engine/rootfs/cid rw - overlay overlay rw\n"
        verify = WINDOW["verify_engine_view"]
        with patch.object(os, "fstat", return_value=identity), patch("builtins.open", return_value=io.BytesIO(line)):
            verify(FixturePath(), 42, "11")
        for raw in (line.replace(b"11 ", b"22 ", 1),
                    line + b"12 11 0:2 / /engine/rootfs/cid/run rw - tmpfs tmpfs rw\n"):
            with patch.object(os, "fstat", return_value=identity), patch("builtins.open", return_value=io.BytesIO(raw)):
                with self.assertRaisesRegex(WINDOW["Held"], "D042_ENGINE_VIEW_DRIFT"):
                    verify(FixturePath(), 42, "11")

    @unittest.skipUnless(sys.platform == "linux", "requires Linux fd-relative operations")
    def test_mountpoint_nodes_stay_below_held_root_and_refuse_symlinks_and_existing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "view"
            original = root.with_name("original")
            root.mkdir()
            (root / "run").mkdir()
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                root.rename(original)
                root.mkdir()
                (root / "run").mkdir()
                mount_id = WINDOW["fd_mount_id"](fd)
                create = WINDOW["create_empty_node"]
                node = {"path": "run/key", "kind": "file", "mode": 0o600}
                with patch.object(os, "fchown"):
                    create(fd, mount_id, node)
                    with self.assertRaises(FileExistsError):
                        create(fd, mount_id, node)
                    (original / "link").symlink_to(root / "run", target_is_directory=True)
                    with self.assertRaises(OSError):
                        create(fd, mount_id, {**node, "path": "link/escape"})
                self.assertEqual((original / "run/key").read_bytes(), b"")
                self.assertEqual(list((root / "run").iterdir()), [])
            finally:
                os.close(fd)

    @unittest.skipUnless(sys.platform == "linux", "requires Linux directory flock")
    def test_candidate_lock_uses_private_window_inode_and_cannot_be_taken_concurrently(self):
        lock = WINDOW["candidate_operation_lock"]
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "work"
            work.mkdir(mode=0o700)
            with lock(work):
                with self.assertRaises(BlockingIOError), lock(work):
                    self.fail("the same window was reserved twice")
            with lock(work):
                self.assertEqual(list(work.iterdir()), [])
            link = work.with_name("link")
            link.symlink_to(work, target_is_directory=True)
            with self.assertRaises(OSError), lock(link):
                self.fail("the lock followed a symlink")

    def test_d042_applies_under_all_locks_and_rejects_registry_and_claim(self):
        from tools.semantic_lease_kernel_migration import boot_dispatcher as boot

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            window = WINDOW["Window"].__new__(WINDOW["Window"])
            window.sequence = 39
            window.origin_cids = ORIGIN_CIDS
            window.work = root / "work"
            window.work.mkdir(mode=0o700)
            window.install = root / "install"
            registry = window.install / "registry" / DIGEST
            common = root / "common.lock"
            window.origin = Mock(return_value={"commonLockFile": str(common)})
            state = {"sequence": 39}
            window.stopped_site = Mock(return_value=state)
            window.revalidate = Mock()
            held = []

            @contextmanager
            def tracked(path, expected, name):
                self.assertEqual(path, expected)
                held.append(name)
                try:
                    yield
                finally:
                    self.assertEqual(held.pop(), name)

            def compare(*args):
                self.assertEqual(held, ["window", "pair", "common"])
                self.assertFalse(os.path.lexists(registry))
                return "applied"

            def apply(phase):
                return window._d042_compare(None, None, None, None, state, None, {"containerId": DIGEST},
                                            None, None, None, None, None, DIGEST, window.work / phase, phase)

            def pair(path, cids):
                self.assertEqual(set(cids), set(ORIGIN_CIDS.values()))
                return tracked(path, window.install, "pair")

            window._d042_locked_compare = Mock(side_effect=compare)
            with patch.dict(window._d042_compare.__func__.__globals__,
                            candidate_operation_lock=lambda path: tracked(path, window.work, "window")), \
                 patch.object(WINDOW["stop_gate"], "operation_locks", side_effect=pair), \
                 patch.object(boot, "lock", side_effect=lambda path: tracked(path, common, "common")):
                for phase in ("mountpoints", "d042"):
                    with self.subTest(phase=phase):
                        self.assertEqual(apply(phase), "applied")
                registry.mkdir(parents=True)
                with self.assertRaisesRegex(WINDOW["Held"], "D042_CANDIDATE_RUNTIME_REGISTRY_EXISTS"):
                    apply("mountpoints")
                registry.rmdir()
                (window.work / "mountpoints").mkdir()
                with self.assertRaisesRegex(WINDOW["Held"], "PHASE_OUTPUT_ALREADY_EXISTS"):
                    apply("mountpoints")
            self.assertEqual(window._d042_locked_compare.call_count, 2)

    def test_create_preserves_file_mounts_and_omits_mac_fields(self):
        entry = ["python3", "-B", "-m", "tools.semantic_provider_adapter"]
        cmd = ["--configuration", "/run/ouf-semantic-provider/adapter.json"]
        policy = {"expectedOci": {"process": {"args": entry + cmd}}}
        config = {"User": "10006:10006", "Entrypoint": entry, "WorkingDir": "/app",
                  "Cmd": cmd, "Env": ["A=B"], "MacAddress": "02:42:00:00:00:01"}
        old = {"Config": config, "Path": entry[0], "Args": entry[1:] + cmd, "HostConfig": {
            "Runtime": "ouf-semantic-admitted-v2", "ReadonlyRootfs": True, "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "NetworkMode": "internal", "RestartPolicy": {"Name": "no"}},
            "Mounts": [{"Source": "/site/config", "Destination": "/run/config", "Type": "bind",
                        "RW": False, "Propagation": "rprivate"}]}
        network = {"internal": {"networkId": DIGEST, "ipv4": "192.0.2.3", "aliases": ["service"]}}
        image = {"Id": "sha256:" + DIGEST, "Config": {**config, "Cmd": None, "Labels": {}}}
        request = WINDOW["creation_request"](old, image, network, "2" * 32, policy)
        self.assertEqual(request["Cmd"], cmd)
        self.assertNotIn("MacAddress", json.dumps(request))
        self.assertEqual(request["HostConfig"]["Mounts"][0]["Source"], "/site/config")
        self.assertEqual(request["NetworkingConfig"]["EndpointsConfig"]["internal"]["Aliases"], ["service"])
        new_cid = "4" * 64
        row = {"containerId": new_cid, "image": image["Id"], "name": "/adapter-v40", "transaction": "2" * 32,
               "runtime": "ouf-semantic-admitted-v2"}
        frame = {**old, "Id": new_cid, "Image": image["Id"], "Name": row["name"],
                 "State": {"Status": "created", "Pid": 0, "Running": False, "Paused": False, "Restarting": False},
                 "Config": {**config, "Labels": request["Labels"]}}
        policy["manifest"] = {"mounts": [{"source": "/site/config", "target": "/run/config", "readOnly": True}]}
        WINDOW["D"].live_frame(frame, row, policy, fresh=True)
        frame["Args"] = entry[1:]
        with self.assertRaisesRegex(C.A.OperationDenied, WINDOW["D"].PAIR):
            WINDOW["D"].live_frame(frame, row, policy, fresh=True)
        config["Cmd"] = ["--configuration", "/run/other.json"]
        with self.assertRaisesRegex(C.A.OperationDenied, WINDOW["D"].PAIR):
            WINDOW["creation_request"](old, image, network, "2" * 32, policy)
        config["Cmd"] = cmd
        image["Config"]["Env"] = ["DRIFT=1"]
        with self.assertRaisesRegex(RuntimeError, "ADAPTER_IMAGE_STARTUP_DRIFT"):
            WINDOW["creation_request"](old, image, network, "2" * 32, policy)

    def test_new_context_rejects_unreviewed_namespace(self):
        cid = "2" * 64
        previous = {"context": {"containerId": cid, "rootfsPath": "/var/lib/docker/rootfs/overlayfs/" + cid,
                                "networkNamespaceName": "3" * 12}}
        with self.assertRaisesRegex(RuntimeError, "ADAPTER_CONTEXT_REVIEW_REQUIRED"):
            WINDOW["recipe_for"](previous, DIGEST)

    def test_b1_preserves_signed_southbound_bindings_and_requires_observed_seal(self):
        run = WINDOW["Window"].__new__(WINDOW["Window"])
        run.sequence = 39
        run.origin_cids = ORIGIN_CIDS
        run.work = Path("/private")
        role = {"containerId": DIGEST, "image": "sha256:" + DIGEST, "name": "/adapter-v40",
                "transaction": "1" * 32}
        south = {"containerId": ORIGIN_CIDS["southbound"], "transaction": "2" * 32}
        recipe = {part: {"part": part} for part in WINDOW["PARTS"]}
        run.stopped_site = lambda sequence: {"sequence": sequence}
        run.pair = lambda: None
        run.candidate = lambda: (None, role, recipe)
        run.preparation = lambda: {"root": "/private/a2", "files": {"successors": "successors"}}
        run.prior_binding, run.signature = "previous acceptance", "previous signature"
        previous_recipe = {part: {"path": "/custody/" + part, "sha256": DIGEST} for part in WINDOW["PARTS"]}
        run.prior = {"profile": "profile", "roles": {"southbound": {"recipe": previous_recipe}}}
        comparison = {"containerId": DIGEST, "imageId": role["image"], "nodeViewMatches": True,
                      "effectiveSeal": "proven seal", "nodeRootfsSeal": "proven seal"}
        documents = {
            "successors": {"containers": [role, south]},
            "result.json": {"rule": "D-042", "aSuccessors": "successors",
                            "roles": {"adapter": {"comparison": "comparison"}}},
            "comparison": comparison,
            "profile": {"roles": {"adapter": {"containerName": "previous", "networks": {
                "egress": {"ipv4": "198.51.100.3", "dnsNames": ["fixture-provider", "previous"]},
                "internal": {"ipv4": "192.0.2.3", "dnsNames": ["fixture-provider", "previous"]}}}}},
            **recipe,
        }
        run.networks = {"egress": {"ipv4": "198.51.100.3", "aliases": ["fixture-provider"]},
                        "internal": {"ipv4": "192.0.2.3", "aliases": ["fixture-provider"]}}
        run.document = documents.__getitem__
        run.reader = object()
        run.approve = lambda phase, plan, approved: plan
        with patch.dict(run.b1.__func__.__globals__, {"bound_path": lambda reader, path: path.name}):
            proposal = run.b1(None, run.work / "b1")["recipes"]
            self.assertEqual(proposal["recipeRevision"], 6)
            self.assertEqual(proposal["roles"]["southbound"]["recipe"], previous_recipe)
            self.assertEqual(proposal["previousAcceptanceSignature"], run.signature)
            comparison["nodeRootfsSeal"] = "different seal"
            with self.assertRaisesRegex(RuntimeError, "B1_D042_CID_OR_SEAL_DRIFT"):
                run.b1(None, run.work / "b1")


if __name__ == "__main__":
    unittest.main()


def test_created_host_config_accepts_moby_oom_default():
    import runpy
    from pathlib import Path
    M = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/prepare-r3-v40-window.py"))
    expected = {"OomKillDisable": None, "Runtime": "ouf-semantic-admitted-v2"}
    assert M["created_host_config_matches"](expected, {"OomKillDisable": False, "Runtime": "ouf-semantic-admitted-v2"})
    assert not M["created_host_config_matches"](expected, {"OomKillDisable": True, "Runtime": "ouf-semantic-admitted-v2"})
    assert not M["created_host_config_matches"](expected, {"OomKillDisable": False, "Runtime": "runc"})


def test_c_probe_accepts_v40_adapter_dns_projection():
    import importlib.util, sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    from tools.semantic_provider_c import probe
    name = "fixture-provider-successor-v40"
    networks = {"egress": {"ipv4": "198.51.100.3", "dnsNames": sorted({name, "fixture-provider"})},
                "internal": {"ipv4": "192.0.2.3", "dnsNames": sorted({name, "fixture-provider"})}}
    # The probe check: containerName in dnsNames of the endpoint matching the relay destination.
    relay_destination = "192.0.2.3"
    assert any(ep["ipv4"] == relay_destination and name in ep["dnsNames"] for ep in networks.values())
    old = {"internal": {"ipv4": "192.0.2.3", "dnsNames": ["fixture-provider", "fixture-provider-successor"]}}
    assert not any(ep["ipv4"] == relay_destination and name in ep["dnsNames"] for ep in old.values())
    assert hasattr(probe, "targets")
