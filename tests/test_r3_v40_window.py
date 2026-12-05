"""Offline tests for the operator delivery, bindings and failure gates."""

import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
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


class ArtifactTests(unittest.TestCase):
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
            stager["write_sources"](hosted, stager["candidate_sources"]())
            output = path / "delivery"
            receipt = BOOKS["delivery"](COMMIT, output, hosted, True)
            self.assertEqual(hashlib.sha256((output / "SHA256SUMS").read_bytes()).hexdigest(), receipt["sha256"])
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


class SiteTests(unittest.TestCase):
    def test_adapter_d042_reuses_descriptor_checks_without_changing_historical_roles(self):
        module = WINDOW["controller"]("d042")
        plan = {"roles": {"adapter": {"comparison": {"ancestors": []}}}}
        with WINDOW["adapter_correction_fds"](module)(plan) as held:
            self.assertEqual(held, [])
        self.assertEqual(module["ROLES"], ("adapter", "southbound"))

    def test_create_preserves_file_mounts_and_omits_mac_fields(self):
        config = {"User": "10006:10006", "Entrypoint": ["python3"], "WorkingDir": "/app",
                  "Cmd": None, "Env": ["A=B"], "MacAddress": "02:42:00:00:00:01"}
        old = {"Config": config, "HostConfig": {
            "Runtime": "ouf-semantic-admitted-v2", "ReadonlyRootfs": True, "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "NetworkMode": "internal", "RestartPolicy": {"Name": "no"}},
            "Mounts": [{"Source": "/site/config", "Destination": "/run/config", "Type": "bind",
                        "RW": False, "Propagation": "rprivate"}]}
        network = {"internal": {"networkId": DIGEST, "ipv4": "172.21.0.3", "aliases": ["service"]}}
        image = {"Id": "sha256:" + DIGEST, "Config": {**config, "Labels": {}}}
        request = WINDOW["creation_request"](old, image, network, "2" * 32)
        self.assertNotIn("MacAddress", json.dumps(request))
        self.assertEqual(request["HostConfig"]["Mounts"][0]["Source"], "/site/config")
        self.assertEqual(request["NetworkingConfig"]["EndpointsConfig"]["internal"]["Aliases"], ["service"])
        image["Config"]["Env"] = ["DRIFT=1"]
        with self.assertRaisesRegex(RuntimeError, "ADAPTER_IMAGE_STARTUP_DRIFT"):
            WINDOW["creation_request"](old, image, network, "2" * 32)

    def test_new_context_rejects_unreviewed_namespace(self):
        cid = "2" * 64
        previous = {"context": {"containerId": cid, "rootfsPath": "/var/lib/docker/rootfs/overlayfs/" + cid,
                                "networkNamespaceName": "3" * 12}}
        with self.assertRaisesRegex(RuntimeError, "ADAPTER_CONTEXT_REVIEW_REQUIRED"):
            WINDOW["recipe_for"](previous, DIGEST)

    def test_b1_preserves_signed_southbound_bindings_and_requires_observed_seal(self):
        run = WINDOW["Window"].__new__(WINDOW["Window"])
        run.work = Path("/private")
        role = {"containerId": DIGEST, "image": "sha256:" + DIGEST, "name": "/adapter-v40",
                "transaction": "1" * 32}
        south = {"containerId": WINDOW["ORIGIN"]["southbound"], "transaction": "2" * 32}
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
            "profile": {"roles": {"adapter": {"containerName": "previous"}}},
            **recipe,
        }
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
